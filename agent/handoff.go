package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/norma/harness"
	actool "github.com/Autumn-27/norma/tool"
)

// workerHandoff is the deterministic execution handoff every intent leaves for
// the next worker/planner. It is deliberately schema-first: fields may be
// sparse on crash, but the file must exist even when the model failed to settle.
type workerHandoff struct {
	IntentID       int64    `json:"intent_id"`
	TerminalReason string   `json:"terminal_reason"`
	Error          string   `json:"error,omitempty"`
	Tested         []string `json:"tested"`
	Confirmed      []string `json:"confirmed"`
	Excluded       []string `json:"excluded"`
	Inconclusive   []string `json:"inconclusive"`
	BlockedBy      []string `json:"blocked_by"`
	ArtifactRefs   []string `json:"artifact_refs"`
	NextBestStep   []string `json:"next_best_step"`
	RouteState     []string `json:"route_state"`
	RiskNotes      []string `json:"risk_notes"`
	CleanupItems   []string `json:"cleanup_items"`
	Unresolved     []string `json:"unresolved_blockers"`
	ReportReady    bool     `json:"report_ready"`
	SkillResults   []string `json:"skill_results"`
	AssetIDs       []int64  `json:"asset_ids,omitempty"`
	Hosts          []string `json:"hosts,omitempty"`
	UpdatedAt      string   `json:"updated_at"`
}

func readWorkerHandoff(path string) (*workerHandoff, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var h workerHandoff
	if err := json.Unmarshal(b, &h); err != nil {
		return nil, err
	}
	return &h, nil
}

type workerHandoffPatch struct {
	Tested       []string `json:"tested"`
	Confirmed    []string `json:"confirmed"`
	Excluded     []string `json:"excluded"`
	Inconclusive []string `json:"inconclusive"`
	BlockedBy    []string `json:"blocked_by"`
	ArtifactRefs []string `json:"artifact_refs"`
	NextBestStep []string `json:"next_best_step"`
	RouteState   []string `json:"route_state"`
	RiskNotes    []string `json:"risk_notes"`
	CleanupItems []string `json:"cleanup_items"`
	Unresolved   []string `json:"unresolved_blockers"`
	SkillResults []string `json:"skill_results"`
	ReportReady  *bool    `json:"report_ready"`
}

func mergeHandoffList(dst []string, src []string) []string {
	if len(src) == 0 {
		return dst
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(dst)+len(src))
	for _, item := range append(dst, src...) {
		item = strings.TrimSpace(item)
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	return out
}

func writeWorkerHandoff(runDir string, intentID int64, reason harness.TerminalReason, runErr error, assetIDs []int64, hosts []string) {
	if strings.TrimSpace(runDir) == "" || intentID <= 0 {
		return
	}
	writeWorkerHandoffPatch(runDir, intentID, func(h *workerHandoff) {
		h.IntentID = intentID
		h.TerminalReason = string(reason)
		if runErr != nil {
			h.Error = runErr.Error()
			if len(h.BlockedBy) == 0 {
				h.BlockedBy = []string{runErr.Error()}
			}
		}
		h.AssetIDs = assetIDs
		h.Hosts = hosts
	})
}

func writeWorkerHandoffPatch(runDir string, intentID int64, patch func(*workerHandoff)) {
	if strings.TrimSpace(runDir) == "" || intentID <= 0 {
		return
	}
	path := filepath.Join(runDir, "handoff.json")
	h, err := readWorkerHandoff(path)
	if err != nil || h == nil {
		h = &workerHandoff{IntentID: intentID}
	}
	patch(h)
	h.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if h.Tested == nil {
		h.Tested = []string{}
	}
	if h.Confirmed == nil {
		h.Confirmed = []string{}
	}
	if h.Excluded == nil {
		h.Excluded = []string{}
	}
	if h.Inconclusive == nil {
		h.Inconclusive = []string{}
	}
	if h.BlockedBy == nil {
		h.BlockedBy = []string{}
	}
	if h.ArtifactRefs == nil {
		h.ArtifactRefs = []string{}
	}
	if h.NextBestStep == nil {
		h.NextBestStep = []string{}
	}
	if h.RouteState == nil {
		h.RouteState = []string{}
	}
	if h.RiskNotes == nil {
		h.RiskNotes = []string{}
	}
	if h.CleanupItems == nil {
		h.CleanupItems = []string{}
	}
	if h.Unresolved == nil {
		h.Unresolved = []string{}
	}
	if h.SkillResults == nil {
		h.SkillResults = []string{}
	}
	b, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, path)
	// Mirror into task shared/ for successor workers, matching death-manifest's
	// cross-worker availability model.
	shared := filepath.Join(filepath.Dir(runDir), "shared")
	if st, err := os.Stat(shared); err == nil && st.IsDir() {
		_ = os.WriteFile(filepath.Join(shared, fmt.Sprintf("handoff_i%d.json", intentID)), b, 0o600)
	}
}

// skillHandoffTool records every Skill invocation into handoff.skill_results so
// skill usage has a durable success/failure write-back even when the run ends
// before the model gets another turn.
type skillHandoffTool struct {
	actool.CoreTool
	runDir   string
	intentID int64
}

func wrapSkillHandoff(tools []actool.CoreTool, runDir string, intentID int64) []actool.CoreTool {
	for i, t := range tools {
		if t != nil && t.Name() == "Skill" {
			tools[i] = &skillHandoffTool{CoreTool: t, runDir: runDir, intentID: intentID}
		}
	}
	return tools
}

func (t *skillHandoffTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	res, err := t.CoreTool.Call(ctx, in, tc)
	var a struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(in, &a)
	status := "success"
	if err != nil || res.IsError {
		status = "failed"
	}
	entry := fmt.Sprintf("%s %s", a.Name, status)
	if flat := strings.TrimSpace(res.Flatten()); flat != "" {
		if len(flat) > 240 {
			flat = flat[:240] + "…"
		}
		entry += ": " + flat
	}
	writeWorkerHandoffPatch(t.runDir, t.intentID, func(h *workerHandoff) {
		h.SkillResults = mergeHandoffList(h.SkillResults, []string{entry})
	})
	return res, err
}
