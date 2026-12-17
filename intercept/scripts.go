package intercept

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"mvdan.cc/sh/v3/syntax"
)

const (
	maxReviewScriptFiles      = 8
	maxReviewScriptTotalBytes = 64 * 1024
	maxReviewScriptHashBytes  = 1 << 20 // 1 MiB cap for hashing oversized files
	maxScriptParseDepth       = 4
)

var scriptInterpreterRe = regexp.MustCompile(`^(python([0-9]+(\.[0-9]+)*)?|bash|sh|node|nodejs|perl|ruby|php)$`)

type scriptReference struct {
	path    string
	problem string
}

func isScriptShellTool(tool string) bool {
	switch tool {
	case "Bash", "shell_open", "Monitor":
		return true
	default:
		return false
	}
}

// staticWord extracts a purely literal shell word with no runtime expansion,
// globbing, or backslash escapes that alter path resolution.
func staticWord(w *syntax.Word) (string, bool) {
	if w == nil {
		return "", false
	}
	return staticWordParts(w.Parts)
}

func staticWordParts(parts []syntax.WordPart) (string, bool) {
	var b strings.Builder
	for _, part := range parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if strings.ContainsAny(p.Value, "*?[]~\\") {
				return "", false
			}
			b.WriteString(p.Value)
		case *syntax.SglQuoted:
			if p.Dollar {
				return "", false
			}
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			s, ok := staticWordParts(p.Parts)
			if !ok {
				return "", false
			}
			b.WriteString(s)
		default:
			return "", false
		}
	}
	return b.String(), true
}

func knownScriptExtension(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".sh", ".bash", ".py", ".py3", ".js", ".mjs", ".cjs", ".rb", ".pl", ".php":
		return true
	default:
		return false
	}
}

// scriptReferences extracts local script paths referenced by command without
// executing any shell or interpreter.
func scriptReferences(command, dir string, depth int) []scriptReference {
	if depth > maxScriptParseDepth {
		return []scriptReference{{problem: "嵌套 Shell 命令超过静态解析深度"}}
	}
	tree, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "review")
	if err != nil {
		return []scriptReference{{problem: "无法静态解析当前 Shell 命令：" + err.Error()}}
	}

	var refs []scriptReference
	curDir := dir
	add := func(word *syntax.Word) {
		p, ok := staticWord(word)
		if !ok || p == "" {
			refs = append(refs, scriptReference{problem: "执行脚本路径包含动态展开，无法确定实际文件"})
			return
		}
		if !filepath.IsAbs(p) {
			if curDir == "" {
				refs = append(refs, scriptReference{path: p, problem: "缺少工作目录，无法安全解析相对脚本路径"})
				return
			}
			p = filepath.Join(curDir, p)
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			refs = append(refs, scriptReference{path: p, problem: "无法解析脚本路径"})
			return
		}
		refs = append(refs, scriptReference{path: abs})
	}

	syntax.Walk(tree, func(node syntax.Node) bool {
		if _, ok := node.(*syntax.FuncDecl); ok {
			return false
		}
		stmt, ok := node.(*syntax.Stmt)
		if !ok {
			return true
		}
		call, ok := stmt.Cmd.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		args := call.Args
		name, ok := staticWord(args[0])
		if !ok {
			return true
		}

		// Strip transparent wrapper commands (env, sudo, exec, nohup, command, nice, timeout).
		for len(args) > 1 {
			wbase := filepath.Base(name)
			if wbase != "env" && wbase != "sudo" && wbase != "exec" && wbase != "nohup" && wbase != "command" && wbase != "nice" && wbase != "timeout" {
				break
			}
			args = args[1:]
			if wbase == "timeout" && len(args) > 1 {
				// Skip optional flags before duration, then duration token.
				for len(args) > 1 {
					v, lit := staticWord(args[0])
					if !lit || !strings.HasPrefix(v, "-") {
						break
					}
					args = args[1:]
				}
				if len(args) > 1 {
					args = args[1:]
				}
			}
			for len(args) > 1 {
				v, lit := staticWord(args[0])
				if !lit || (!strings.HasPrefix(v, "-") && !(wbase == "env" && strings.Contains(v, "="))) {
					break
				}
				args = args[1:]
			}
			name, ok = staticWord(args[0])
			if !ok {
				return true
			}
		}

		base := filepath.Base(name)
		if base == "cd" {
			if len(args) == 2 {
				p, known := staticWord(args[1])
				if known && p != "-" {
					if filepath.IsAbs(p) {
						curDir = p
					} else if curDir != "" {
						curDir = filepath.Join(curDir, p)
					}
				} else {
					curDir = ""
				}
			} else {
				curDir = ""
			}
			return true
		}

		if base == "source" || base == "." {
			if len(args) > 1 {
				add(args[1])
			} else {
				refs = append(refs, scriptReference{problem: "source 缺少脚本路径"})
			}
			return true
		}

		if scriptInterpreterRe.MatchString(base) {
			inspectInterpreterCall(&refs, base, args, stmt, curDir, depth, add)
			return true
		}

		if knownScriptExtension(base) {
			add(args[0])
		}
		return true
	})
	return refs
}

func inspectInterpreterCall(
	refs *[]scriptReference,
	base string,
	args []*syntax.Word,
	stmt *syntax.Stmt,
	curDir string,
	depth int,
	add func(*syntax.Word),
) {
	isShell := base == "bash" || base == "sh"
	isPython := strings.HasPrefix(base, "python")
	isNode := base == "node" || base == "nodejs"
	isPHP := base == "php"
	isPerl := base == "perl"
	isRuby := base == "ruby"

	endOfFlags := false
	for i := 1; i < len(args); i++ {
		val, lit := staticWord(args[i])
		if !lit {
			add(args[i])
			return
		}
		if !endOfFlags {
			if val == "--" {
				endOfFlags = true
				continue
			}
			if val == "-" {
				break
			}
			// Inline execution flags.
			if isShell && (val == "-c" || (strings.HasPrefix(val, "-") && !strings.HasPrefix(val, "--") && strings.Contains(val, "c"))) {
				if i+1 < len(args) {
					if inline, known := staticWord(args[i+1]); known {
						*refs = append(*refs, scriptReferences(inline, curDir, depth+1)...)
					} else {
						*refs = append(*refs, scriptReference{problem: "Shell 内联执行内容不确定"})
					}
				}
				return
			}
			if (isPython && val == "-c") ||
				(isNode && (val == "-e" || val == "--eval" || val == "-p" || val == "--print")) ||
				((isPerl || isRuby) && (val == "-e" || (isPerl && val == "-E"))) ||
				(isPHP && val == "-r") {
				return
			}
			if isPython && val == "-m" {
				return
			}
			if strings.HasPrefix(val, "-") {
				if interpreterFlagTakesArg(base, val) {
					i++
				}
				continue
			}
		}
		add(args[i])
		return
	}

	for _, r := range stmt.Redirs {
		if r.Op == syntax.RdrIn {
			add(r.Word)
			return
		}
		if r.Hdoc != nil || r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc || r.Op == syntax.WordHdoc {
			return
		}
	}
}

func interpreterFlagTakesArg(base, flag string) bool {
	switch {
	case strings.HasPrefix(base, "python"):
		return flag == "-W" || flag == "-X" || flag == "-Q"
	case base == "bash" || base == "sh":
		return flag == "-o" || flag == "-O"
	case base == "node" || base == "nodejs":
		return flag == "-r" || flag == "--require"
	case base == "ruby":
		return flag == "-I" || flag == "-r"
	case base == "perl":
		return flag == "-I"
	case base == "php":
		return flag == "-d" || flag == "-c" || flag == "-z"
	default:
		return false
	}
}

// captureScripts inspects command-based tool calls for local script arguments,
// safely reads them inside workingDir via os.Root (blocking symlink and path
// escapes), and returns bounded snapshots (<=16 KiB per script).
func captureScripts(workingDir, tool string, arguments json.RawMessage) ([]ReviewScript, string) {
	if !isScriptShellTool(tool) {
		return nil, ""
	}
	var in struct {
		Command string `json:"command"`
	}
	if json.Unmarshal(arguments, &in) != nil || strings.TrimSpace(in.Command) == "" {
		return nil, ""
	}

	refs := scriptReferences(in.Command, workingDir, 0)
	if len(refs) == 0 {
		return nil, ""
	}

	var (
		root    *os.Root
		rootErr error
		absRoot string
	)
	if strings.TrimSpace(workingDir) == "" {
		rootErr = fmt.Errorf("缺少工作目录，无法安全读取脚本")
	} else {
		absRoot, rootErr = filepath.Abs(workingDir)
		if rootErr == nil {
			root, rootErr = os.OpenRoot(absRoot)
		}
	}
	if root != nil {
		defer root.Close()
	}

	var (
		files      []ReviewScript
		seen       = map[string]bool{}
		status     = "complete"
		totalBytes int
	)
	for _, ref := range refs {
		key := ref.path + "\x00" + ref.problem
		if seen[key] {
			continue
		}
		seen[key] = true

		file := ReviewScript{Path: ref.path, ReadError: ref.problem}
		if file.Path == "" {
			file.Path = "<无法确定的脚本>"
		}
		if ref.problem != "" {
			status = "incomplete"
			files = append(files, file)
			continue
		}
		if len(files) >= maxReviewScriptFiles {
			files = append(files, ReviewScript{Path: file.Path, ReadError: "本次调用超过 8 个脚本文件"})
			status = "incomplete"
			break
		}
		if rootErr != nil {
			file.ReadError = rootErr.Error()
			status = "incomplete"
			files = append(files, file)
			continue
		}

		snap, ok := readScriptInRoot(root, absRoot, ref.path, maxReviewScriptTotalBytes-totalBytes)
		if !ok {
			status = "incomplete"
		}
		totalBytes += len(snap.Content)
		files = append(files, snap)
	}

	if len(files) == 0 {
		return nil, ""
	}
	return files, status
}

func readScriptInRoot(root *os.Root, absRoot, targetPath string, remainingBudget int) (ReviewScript, bool) {
	file := ReviewScript{Path: targetPath}

	rel, err := filepath.Rel(absRoot, targetPath)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		file.ReadError = "脚本路径超出工作目录范围"
		return file, false
	}

	info, err := root.Stat(rel)
	if err != nil {
		file.ReadError = err.Error()
		return file, false
	}
	if !info.Mode().IsRegular() {
		file.ReadError = "不是普通文件"
		return file, false
	}
	file.Bytes = info.Size()

	f, err := root.Open(rel)
	if err != nil {
		file.ReadError = err.Error()
		return file, false
	}
	defer f.Close()

	// Read up to maxReviewScriptHashBytes+1 so we can compute SHA-256 even for
	// moderately oversized scripts while keeping memory bounded.
	buf, err := io.ReadAll(io.LimitReader(f, maxReviewScriptHashBytes+1))
	if err != nil {
		file.ReadError = err.Error()
		return file, false
	}
	if int64(len(buf)) <= maxReviewScriptHashBytes {
		sum := sha256.Sum256(buf)
		file.SHA256 = hex.EncodeToString(sum[:])
	}

	limit := min(maxReviewScriptSnippetBytes, max(0, remainingBudget))
	snippet, cut, valid := boundedScriptSnippet(buf, limit)
	if !valid {
		file.ReadError = "脚本不是有效 UTF-8 文本"
		return file, false
	}
	file.Content = snippet

	if cut || int64(len(buf)) > int64(limit) {
		file.Truncated = true
		file.ReadError = fmt.Sprintf("脚本超过 %d 字节快照限制，仅附加截断片段", maxReviewScriptSnippetBytes)
		return file, false
	}
	file.Complete = true
	return file, true
}

func boundedScriptSnippet(buf []byte, limit int) (snippet string, truncated bool, validUTF8 bool) {
	checkLen := min(len(buf), maxReviewScriptSnippetBytes)
	if bytes.IndexByte(buf[:checkLen], 0) >= 0 {
		return "", false, false
	}
	if len(buf) <= limit {
		if !utf8.Valid(buf) {
			return "", false, false
		}
		return string(buf), false, true
	}
	if limit <= 0 {
		return "", true, true
	}
	prefix := buf[:limit]
	for trim := 0; trim < utf8.UTFMax && len(prefix) > 0 && !utf8.Valid(prefix); trim++ {
		prefix = prefix[:len(prefix)-1]
	}
	if !utf8.Valid(prefix) {
		return "", true, false
	}
	return string(prefix), true, true
}
