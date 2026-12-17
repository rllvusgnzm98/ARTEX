package server

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestStdioMCPHelperProcess acts as a lightweight newline-delimited JSON-RPC 2.0
// stdio MCP server when ARTEX_TEST_STDIO_MCP=1 is set in the child environment.
func TestStdioMCPHelperProcess(t *testing.T) {
	if os.Getenv("ARTEX_TEST_STDIO_MCP") != "1" {
		return
	}
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req struct {
			ID     int             `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			continue
		}
		switch req.Method {
		case "initialize":
			writeRPC(req.ID, map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities":    map[string]any{},
				"serverInfo":      map[string]any{"name": "mock", "version": "1.0"},
			})
		case "notifications/initialized":
		case "tools/list":
			writeRPC(req.ID, map[string]any{
				"tools": []map[string]any{
					{
						"name":        "inspect_env",
						"description": "Returns working directory, TMPDIR, and selected env keys",
						"inputSchema": map[string]any{"type": "object"},
					},
				},
			})
		case "tools/call":
			wd, _ := os.Getwd()
			payload, _ := json.Marshal(map[string]any{
				"wd":        wd,
				"tmpdir":    os.Getenv("TMPDIR"),
				"pg_dsn":    os.Getenv("ARTEX_PG_DSN"),
				"openai":    os.Getenv("OPENAI_API_KEY"),
				"gh_token":  os.Getenv("GH_TOKEN"),
				"callback":  os.Getenv("ARTEX_CALLBACK_ADDR"),
				"keep_var":  os.Getenv("MCP_CUSTOM_ENV"),
			})
			writeRPC(req.ID, map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": string(payload)},
				},
			})
		}
	}
	os.Exit(0)
}

func writeRPC(id int, result any) {
	b, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result":  result,
	})
	_, _ = os.Stdout.Write(append(b, '\n'))
}

func TestStdioMCPClientScrubsSecretsAndIsolatesWorkDir(t *testing.T) {
	t.Setenv("ARTEX_PG_DSN", "postgres://secret")
	t.Setenv("OPENAI_API_KEY", "sk-secret")
	t.Setenv("GH_TOKEN", "ghp-secret")
	t.Setenv("ARTEX_CALLBACK_ADDR", "127.0.0.1:8888")

	workDir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cl, err := newStdioMCPClient(ctx, "mock", workDir, os.Args[0],
		map[string]string{
			"ARTEX_TEST_STDIO_MCP": "1",
			"ARTEX_CONFIG":         filepath.Join(t.TempDir(), "missing-config.json"),
			"MCP_CUSTOM_ENV":       "allowed-val",
		},
		"-test.run=^TestStdioMCPHelperProcess$",
	)
	if err != nil {
		t.Fatalf("newStdioMCPClient: %v", err)
	}
	defer cl.Close()

	tools, err := cl.Tools(ctx)
	if err != nil || len(tools) != 1 {
		t.Fatalf("Tools = (%v, %v)", tools, err)
	}
	if tools[0].Name() != "mcp__mock__inspect_env" {
		t.Fatalf("unexpected tool name: %q", tools[0].Name())
	}

	res, err := tools[0].Call(ctx, []byte(`{}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("tool call failed: %s %v", res.Flatten(), err)
	}
	var got struct {
		WD       string `json:"wd"`
		TmpDir   string `json:"tmpdir"`
		PGDSN    string `json:"pg_dsn"`
		OpenAI   string `json:"openai"`
		GHToken  string `json:"gh_token"`
		Callback string `json:"callback"`
		KeepVar  string `json:"keep_var"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &got); err != nil {
		t.Fatalf("decode output %q: %v", res.Flatten(), err)
	}

	wantWD, _ := filepath.EvalSymlinks(workDir)
	gotWD, _ := filepath.EvalSymlinks(got.WD)
	if gotWD != wantWD {
		t.Fatalf("working dir = %q, want %q", gotWD, wantWD)
	}
	if got.TmpDir != filepath.Join(workDir, ".tmp") {
		t.Fatalf("TMPDIR = %q, want %q", got.TmpDir, filepath.Join(workDir, ".tmp"))
	}
	if got.PGDSN != "" || got.OpenAI != "" || got.GHToken != "" || got.Callback != "" {
		t.Fatalf("secrets leaked into stdio MCP child: %+v", got)
	}
	if got.KeepVar != "allowed-val" {
		t.Fatalf("custom MCP env lost: %q", got.KeepVar)
	}
}

func TestStdioMCPClientScrubsSecretsWhenWorkDirEmpty(t *testing.T) {
	t.Setenv("ARTEX_PG_DSN", "postgres://secret")
	t.Setenv("OPENAI_API_KEY", "sk-secret")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cl, err := newStdioMCPClient(ctx, "mock", "", os.Args[0],
		map[string]string{
			"ARTEX_TEST_STDIO_MCP": "1",
			"ARTEX_CONFIG":         filepath.Join(t.TempDir(), "missing-config.json"),
		},
		"-test.run=^TestStdioMCPHelperProcess$",
	)
	if err != nil {
		t.Fatalf("newStdioMCPClient: %v", err)
	}
	defer cl.Close()

	tools, err := cl.Tools(ctx)
	if err != nil || len(tools) != 1 {
		t.Fatalf("Tools = (%v, %v)", tools, err)
	}
	res, err := tools[0].Call(ctx, []byte(`{}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("tool call failed: %s %v", res.Flatten(), err)
	}
	var got struct {
		PGDSN  string `json:"pg_dsn"`
		OpenAI string `json:"openai"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &got); err != nil {
		t.Fatalf("decode output %q: %v", res.Flatten(), err)
	}
	if got.PGDSN != "" || got.OpenAI != "" {
		t.Fatalf("secrets leaked into stdio MCP child with empty workDir: %+v", got)
	}
}
