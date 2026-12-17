package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// Regression: symlink escape planted inside a workspace must never allow Read,
// Write, Edit, MultiEdit, LS, Glob, or Grep to read or modify host files outside
// the confined root.
func TestConfinedFileToolsRefuseSymlinkEscape(t *testing.T) {
	outside := t.TempDir()
	secret := filepath.Join(outside, "jwt.key")
	if err := os.WriteFile(secret, []byte("TOPSECRET-KEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	mustSymlink := func(target, name string) {
		t.Helper()
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	mustSymlink(secret, "k")       // file symlink out
	mustSymlink(outside, "outdir") // directory symlink out
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "notes.txt"), []byte("hello needle\nbye\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustSymlink("sub/notes.txt", "inner") // symlink that stays inside: allowed

	tools := map[string]actool.CoreTool{}
	for _, tl := range wrapLocalFileTools(actool.DefaultTools(), root, "") {
		tools[tl.Name()] = tl
	}
	call := func(name, in string) string {
		t.Helper()
		res, err := tools[name].Call(context.Background(), json.RawMessage(in), &actool.ToolContext{WorkingDir: root})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		b, _ := json.Marshal(res)
		return string(b)
	}
	mustJSON := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	leaks := []struct{ name, in string }{
		{"Grep", mustJSON(map[string]any{"pattern": "TOPSECRET", "path": root, "output_mode": "content"})},
		{"Grep", mustJSON(map[string]any{"pattern": "TOPSECRET", "path": filepath.Join(root, "k"), "output_mode": "content"})},
		{"Read", mustJSON(map[string]any{"file_path": filepath.Join(root, "k")})},
		{"Read", mustJSON(map[string]any{"file_path": filepath.Join(root, "outdir", "jwt.key")})},
		{"Edit", mustJSON(map[string]any{"file_path": filepath.Join(root, "k"), "old_string": "TOPSECRET", "new_string": "X"})},
		{"MultiEdit", mustJSON(map[string]any{"file_path": filepath.Join(root, "k"), "edits": []map[string]any{{"old_string": "TOPSECRET", "new_string": "X"}}})},
		{"LS", mustJSON(map[string]any{"path": filepath.Join(root, "outdir")})},
		{"Glob", mustJSON(map[string]any{"pattern": "**/*.key", "path": root})},
	}
	for _, l := range leaks {
		out := call(l.name, l.in)
		listing := l.name == "LS" || l.name == "Glob"
		if strings.Contains(out, "TOPSECRET") || (listing && strings.Contains(out, "jwt.key")) {
			t.Errorf("%s %s leaked outside file: %s", l.name, l.in, out)
		}
	}
	if got, _ := os.ReadFile(secret); string(got) != "TOPSECRET-KEY\n" {
		t.Fatalf("outside file modified: %q", got)
	}
	_ = call("Write", mustJSON(map[string]any{"file_path": filepath.Join(root, "outdir", "planted"), "content": "x"}))
	if _, err := os.Stat(filepath.Join(outside, "planted")); err == nil {
		t.Fatal("Write followed a directory symlink out of the workspace")
	}

	// Normal behaviour still works within hostRoot.
	if out := call("Grep", mustJSON(map[string]any{"pattern": "needle", "path": root, "output_mode": "content"})); !strings.Contains(out, "needle") {
		t.Errorf("Grep lost legitimate match: %s", out)
	}
	if out := call("Read", mustJSON(map[string]any{"file_path": "inner"})); !strings.Contains(out, "hello needle") {
		t.Errorf("Read of in-workspace symlink failed: %s", out)
	}
	newFile := filepath.Join(root, "new", "dir", "a.txt")
	if out := call("Write", mustJSON(map[string]any{"file_path": newFile, "content": "abc"})); !strings.Contains(out, "Created") {
		t.Errorf("Write: %s", out)
	}
	if out := call("Edit", mustJSON(map[string]any{"file_path": newFile, "old_string": "abc", "new_string": "xyz"})); !strings.Contains(out, "Edited") {
		t.Errorf("Edit: %s", out)
	}
	if out := call("MultiEdit", mustJSON(map[string]any{"file_path": newFile, "edits": []map[string]any{{"old_string": "xyz", "new_string": "123"}}})); !strings.Contains(out, "Applied 1 edits") {
		t.Errorf("MultiEdit: %s", out)
	}
	if out := call("Glob", mustJSON(map[string]any{"pattern": "**/*.txt"})); !strings.Contains(out, "a.txt") {
		t.Errorf("Glob: %s", out)
	}
	if out := call("LS", mustJSON(map[string]any{"path": filepath.Join(root, "sub")})); !strings.Contains(out, "notes.txt") {
		t.Errorf("LS: %s", out)
	}
}
