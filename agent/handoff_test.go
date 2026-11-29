package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/harness"
	actool "github.com/Autumn-27/norma/tool"
)

func TestWorkerHandoffWrittenOnTimeout(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(filepath.Dir(dir), "shared"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeWorkerHandoff(dir, 42, harness.TerminalReason("budget"), context.DeadlineExceeded, []int64{7}, []string{"10.0.0.8"})
	b, err := os.ReadFile(filepath.Join(dir, "handoff.json"))
	if err != nil {
		t.Fatal(err)
	}
	var h workerHandoff
	if err := json.Unmarshal(b, &h); err != nil {
		t.Fatal(err)
	}
	if h.IntentID != 42 || h.TerminalReason == "" || len(h.BlockedBy) == 0 || h.Tested == nil || h.NextBestStep == nil {
		t.Fatalf("bad handoff: %+v", h)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "shared", "handoff_i42.json")); err != nil {
		t.Fatalf("shared handoff missing: %v", err)
	}
}

func TestWorkerHandoffPatchMergesStructuredFields(t *testing.T) {
	dir := t.TempDir()
	writeWorkerHandoffPatch(dir, 7, func(h *workerHandoff) {
		h.Tested = []string{"smb signing"}
		h.Inconclusive = []string{"named pipe auth"}
	})
	writeWorkerHandoffPatch(dir, 7, func(h *workerHandoff) {
		h.Tested = []string{"smb signing", "winrm"}
		h.CleanupItems = []string{"sess.jsp removed"}
		h.ReportReady = true
	})
	h, err := readWorkerHandoff(filepath.Join(dir, "handoff.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(h.Tested, ",") != "smb signing,winrm" || !h.ReportReady || len(h.CleanupItems) != 1 {
		t.Fatalf("patch failed: %+v", h)
	}
}

func TestSkillResultWritesHandoff(t *testing.T) {
	dir := t.TempDir()
	base := actool.Build(actool.Spec{Name: "Skill", Schema: obj(map[string]any{}), Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
		return actool.Text("loaded"), nil
	}})
	tools := wrapSkillHandoff([]actool.CoreTool{base}, dir, 9)
	if _, err := tools[0].Call(context.Background(), json.RawMessage(`{"name":"tunnel-recovery"}`), &actool.ToolContext{}); err != nil {
		t.Fatal(err)
	}
	h, err := readWorkerHandoff(filepath.Join(dir, "handoff.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(h.SkillResults) != 1 || !strings.Contains(h.SkillResults[0], "tunnel-recovery success") {
		t.Fatalf("skill result not recorded: %+v", h)
	}
}
