package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const scanMaxFileBytes = 256 << 20

var scanReaders = map[string]func(io.Reader, *scanIngest) error{
	"nmap-xml": readNmapXML,
	"nuclei-jsonl": func(r io.Reader, s *scanIngest) (err error) {
		s.Oversized, err = readJSONLines(r, s.addNuclei)
		return err
	},
	"httpx-jsonl": func(r io.Reader, s *scanIngest) (err error) {
		s.Oversized, err = readJSONLines(r, s.addHttpx)
		return err
	},
	"ffuf-json": readFfufJSON,
}

// openScanOutput 使用 os.OpenRoot 将文件读取严格限制在当前工作目录内，拒绝目录穿越、
// 符号链接、非常规文件以及超过 256 MiB 的文件。支持相对路径或位于工作目录内的绝对路径。
func openScanOutput(root, path string) (*os.File, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("当前运行未提供工作目录，无法定位扫描输出文件")
	}
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("path 不能为空")
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("working directory: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, fmt.Errorf("working directory: %w", err)
	}
	rel := path
	if filepath.IsAbs(path) {
		clean := filepath.Clean(path)
		if r, rerr := filepath.Rel(absRoot, clean); rerr == nil && r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator)) {
			rel = r
		} else if r2, rerr2 := filepath.Rel(realRoot, clean); rerr2 == nil && r2 != ".." && !strings.HasPrefix(r2, ".."+string(filepath.Separator)) {
			rel = r2
		} else {
			return nil, fmt.Errorf("路径 %s 超出当前工作目录范围", path)
		}
	}
	if slices.Contains(strings.Split(filepath.ToSlash(rel), "/"), "..") {
		return nil, errors.New("path 不得包含 ..")
	}
	rel = filepath.Clean(rel)
	if rel == "." || rel == "" {
		return nil, errors.New("path 不是普通文件")
	}
	r, err := os.OpenRoot(realRoot)
	if err != nil {
		return nil, fmt.Errorf("working directory: %w", err)
	}
	defer r.Close()

	parts := strings.Split(filepath.ToSlash(rel), "/")
	cur := ""
	for i, part := range parts {
		if i == 0 {
			cur = part
		} else {
			cur = filepath.Join(cur, part)
		}
		fi, err := r.Lstat(cur)
		if err != nil {
			return nil, err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("不允许读取符号链接")
		}
		if i == len(parts)-1 && !fi.Mode().IsRegular() {
			return nil, errors.New("path 不是普通文件")
		}
	}
	f, err := r.Open(rel)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	switch {
	case err != nil || !st.Mode().IsRegular():
		err = errors.New("path 不是普通文件")
	case st.Size() > scanMaxFileBytes:
		err = fmt.Errorf("文件大小 %d 字节超过上限 %d 字节", st.Size(), scanMaxFileBytes)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func (t *ToolSet) ingestScanOutput() actool.CoreTool {
	const name = "ingest_scan_output"
	return actool.Build(actool.Spec{
		Name: name,
		Description: "流式解析扫描器输出文件并结构化写入资产图与探索事实，无需用 cat/jq 把海量原始扫描日志读进上下文。\n" +
			"先在 Bash 中用 -oX（nmap）、-jsonl -o（nuclei）、-json -o（httpx）或 -of json -o（ffuf）写出文件，再调用本工具传入 format 与工作目录内路径。\n" +
			"支持格式：nmap-xml（登记 IP 与开放端口服务 + 每主机一条事实）、nuclei-jsonl（登记目标资产 + 每条命中写一条待验证事实，需复核确认后再调 report_finding）、httpx-jsonl（登记 HTTP 服务资产与技术栈 + 每 URL 一条事实）、ffuf-json（登记 URL 资产 + 每命中一条事实）。\n" +
			"单文件上限 256 MiB / 50000 条记录，自动去重且仅向上下文返回精简统计与每类前 20 条摘要。",
		Schema: obj(map[string]any{
			"format": map[string]any{
				"type":        "string",
				"enum":        []string{"nmap-xml", "nuclei-jsonl", "httpx-jsonl", "ffuf-json"},
				"description": "扫描输出格式",
			},
			"path": str("扫描输出文件路径（相对于当前工作目录，或工作目录内的路径）"),
		}, "format", "path"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			return t.needExploration(name, func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				return t.runScanIngest(ctx, in, tc)
			})(ctx, in)
		},
	})
}

func (t *ToolSet) runScanIngest(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if t.as == nil {
		return actool.Errorf("ingest_scan_output 不可用：资产存储未初始化"), nil
	}
	var a struct {
		Format string `json:"format"`
		Path   string `json:"path"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("参数错误: " + err.Error()), nil
	}
	read := scanReaders[a.Format]
	if read == nil {
		return actool.Errorf("format 必须为 nmap-xml, nuclei-jsonl, httpx-jsonl, ffuf-json 之一"), nil
	}
	root := ""
	if tc != nil {
		root = tc.WorkingDir
	}
	f, err := openScanOutput(root, a.Path)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	defer f.Close()
	s := newScanIngest()
	if err := read(io.LimitReader(f, scanMaxFileBytes), s); err != nil {
		return actool.Errorf("文件无法按 " + a.Format + " 格式解析"), nil
	}

	out := map[string]any{
		"format": a.Format, "hosts": len(s.hosts), "ports": s.Ports, "urls": len(s.urls), "events": s.Events,
		"skipped": s.Skipped, "oversized_lines": s.Oversized, "over_cap": s.OverCap, "truncated": s.Truncated, "notable": s.Notable,
	}
	if len(s.Assets) > 0 {
		raw, _ := json.Marshal(map[string]any{"assets": s.Assets})
		r, err := t.insertAssets().Call(ctx, raw, nil)
		if err != nil || r.IsError {
			return r, err
		}
		var res struct {
			Results []json.RawMessage `json:"results"`
			Errors  []struct {
				Error string `json:"error"`
			} `json:"errors"`
		}
		_ = json.Unmarshal([]byte(r.Flatten()), &res)
		out["assets_written"] = len(res.Results)
		if len(res.Errors) > 0 {
			var errs []string
			for _, e := range res.Errors[:min(len(res.Errors), scanNotableMax)] {
				errs = append(errs, e.Error)
			}
			out["asset_errors"] = map[string]any{"count": len(res.Errors), "first": errs}
		}
	}
	written, existing, errs, err := t.recordScanFacts(ctx, s.Facts)
	if err != nil {
		return actool.Errorf("facts: " + err.Error()), nil
	}
	out["facts_written"], out["facts_existing"] = written, existing
	if len(errs) > 0 {
		out["fact_errors"] = errs
	}
	return jsonResult(out)
}

func (t *ToolSet) recordScanFacts(ctx context.Context, facts []factItem) (written, existing int, errs []string, err error) {
	seen := map[string]bool{}
	key := func(summary, detail string) string { return summary + "\x00" + detail }
	for before, more := int64(0), true; more; {
		var nodes []*db.Node
		if nodes, more, err = t.ts.ListByKindPage(db.KindFact, before, 500); err != nil {
			return 0, 0, nil, err
		}
		for _, n := range nodes {
			var p struct {
				Summary string `json:"summary"`
				Detail  string `json:"detail"`
			}
			if json.Unmarshal(n.Payload, &p) == nil {
				seen[key(p.Summary, p.Detail)] = true
			}
			before = n.ID
		}
	}
	for _, f := range facts {
		k := key(f.Summary, f.Detail)
		if seen[k] {
			existing++
			continue
		}
		if _, err := t.recordOneFactCtx(ctx, f, t.ownerNode); err != nil {
			if len(errs) < scanNotableMax {
				errs = append(errs, err.Error())
			}
			continue
		}
		seen[k] = true
		written++
	}
	return written, existing, errs, nil
}
