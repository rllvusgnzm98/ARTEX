package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// wrapLocalFileTools confines built-in filesystem tools (Read, Write, Edit,
// MultiEdit, LS, Glob, Grep) to hostRoot using kernel os.Root symlink escape
// protection, so one task/session cannot read or overwrite another's files or
// host paths.
func wrapLocalFileTools(tools []actool.CoreTool, hostRoot, defaultSubdir string) []actool.CoreTool {
	out := make([]actool.CoreTool, len(tools))
	cleanRoot := filepath.Clean(hostRoot)
	for i, t := range tools {
		if t == nil {
			continue
		}
		switch t.Name() {
		case "Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep":
			out[i] = &localFileTool{
				CoreTool:      t,
				hostRoot:      cleanRoot,
				defaultSubdir: defaultSubdir,
			}
		default:
			out[i] = t
		}
	}
	return out
}

// defaultDisallowedTools returns SDK-injected tools that should be blocked by
// default. Monitor spawns background host watches inside the control-plane
// process, so it is denied unless ARTEX_ALLOW_MONITOR=1 is explicitly set.
func defaultDisallowedTools() []string {
	if envBoolFlag("ARTEX_ALLOW_MONITOR", false) {
		return nil
	}
	return []string{"Monitor"}
}

type localFileTool struct {
	actool.CoreTool
	hostRoot      string
	defaultSubdir string
}

func (l *localFileTool) AcceptsRawInput() bool {
	return forwardAcceptsRawInput(l.CoreTool)
}

func (l *localFileTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	rewritten, err := l.rewriteInput(in)
	if err != nil {
		return actool.Errorf("Error: " + err.Error()), nil
	}
	// Adjust ToolContext.WorkingDir to the confined default directory so
	// relative operations (LS/Glob/Grep without explicit path) stay in hostRoot.
	subTC := tc
	if tc != nil {
		cp := *tc
		if l.defaultSubdir != "" {
			cp.WorkingDir = filepath.Join(l.hostRoot, l.defaultSubdir)
		} else {
			cp.WorkingDir = l.hostRoot
		}
		subTC = &cp
	}
	// Never hand host paths to norma's os.*-based tools: run through os.Root
	// on hostRoot so symlinks (or raced-in links) cannot escape the workspace.
	cfs, oerr := openConfinedFS(l.hostRoot)
	if oerr != nil {
		return actool.Errorf("Error: workspace unavailable: " + oerr.Error()), nil
	}
	defer cfs.Close()
	return cfs.call(l.Name(), rewritten, subTC)
}

func (l *localFileTool) defaultDir() string {
	if l.defaultSubdir != "" {
		return filepath.Join(l.hostRoot, l.defaultSubdir)
	}
	return l.hostRoot
}

func (l *localFileTool) rewriteInput(in json.RawMessage) (json.RawMessage, error) {
	var m map[string]any
	if len(bytes.TrimSpace(in)) == 0 {
		m = map[string]any{}
	} else if err := json.Unmarshal(in, &m); err != nil {
		return in, nil
	}
	if m == nil {
		m = map[string]any{}
	}
	changed := false
	for _, key := range []string{"file_path", "path"} {
		rawVal, exists := m[key]
		if !exists {
			continue
		}
		strVal, ok := rawVal.(string)
		if !ok {
			continue
		}
		if strings.TrimSpace(strVal) == "" && (l.Name() == "LS" || l.Name() == "Glob" || l.Name() == "Grep") {
			resolved, allowed := ResolveConfined(l.hostRoot, l.defaultSubdir, ".")
			if !allowed {
				return nil, fmt.Errorf("path %q is outside task workspace (%s)", strVal, l.hostRoot)
			}
			m[key] = resolved
			changed = true
			continue
		}
		resolved, allowed := ResolveConfined(l.hostRoot, l.defaultSubdir, strVal)
		if !allowed {
			return nil, fmt.Errorf("path %q is outside task workspace (%s)", strVal, l.hostRoot)
		}
		m[key] = resolved
		changed = true
	}
	if !changed && (l.Name() == "LS" || l.Name() == "Glob" || l.Name() == "Grep") {
		if _, hasPath := m["path"]; !hasPath {
			resolved, allowed := ResolveConfined(l.hostRoot, l.defaultSubdir, ".")
			if !allowed {
				m["path"] = l.defaultDir()
			} else {
				m["path"] = resolved
			}
			changed = true
		}
	}
	if !changed {
		return in, nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return in, err
	}
	return b, nil
}

// ResolveConfined maps candidate (which may be relative to root, relative to
// defaultSubdir, or an absolute path inside root) to a resolved host path inside
// root, verifying that neither lexical traversal ("..") nor any existing
// symlink component escapes root.
func ResolveConfined(root, defaultSubdir, candidate string) (string, bool) {
	rootClean := filepath.Clean(root)
	if rootClean == "" || rootClean == "." {
		return "", false
	}
	rootReal, err := evalDeepest(rootClean)
	if err != nil {
		return "", false
	}

	raw := strings.TrimSpace(candidate)
	var joined string
	switch {
	case raw == "" || raw == ".":
		if defaultSubdir != "" {
			joined = filepath.Join(rootClean, defaultSubdir)
		} else {
			joined = rootClean
		}
	case filepath.IsAbs(raw):
		cleaned := filepath.Clean(raw)
		if !isWithin(rootClean, cleaned) && !isWithin(rootReal, cleaned) {
			return "", false
		}
		joined = cleaned
	default:
		if defaultSubdir != "" {
			joined = filepath.Join(rootClean, defaultSubdir, filepath.FromSlash(raw))
		} else {
			joined = filepath.Join(rootClean, filepath.FromSlash(raw))
		}
	}

	joined = filepath.Clean(joined)
	if !isWithin(rootClean, joined) && !isWithin(rootReal, joined) {
		return "", false
	}

	resolved, err := evalDeepest(joined)
	if err != nil {
		return "", false
	}
	if !isWithin(rootReal, resolved) {
		return "", false
	}
	return resolved, true
}

// evalDeepest resolves symlinks for the deepest existing ancestor of p and
// re-attaches any non-existent trailing path components.
func evalDeepest(p string) (string, error) {
	p = filepath.Clean(p)
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return real, nil
	}
	var tail []string
	cur := p
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return p, nil
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
		if real, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{real}, tail...)
			return filepath.Clean(filepath.Join(parts...)), nil
		}
	}
}

func isWithin(root, candidate string) bool {
	if candidate == root {
		return true
	}
	sep := string(os.PathSeparator)
	if strings.HasSuffix(root, sep) {
		return strings.HasPrefix(candidate, root)
	}
	return strings.HasPrefix(candidate, root+sep)
}
