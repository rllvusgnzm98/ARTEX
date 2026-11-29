package agent

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// ScenarioRecord is one offline eval record. It mirrors the JSONL emitted by
// scripts/cybersec_extract.py from instruction datasets (oi-uae cyber-security
// style: messages + metadata), but only needs domain + text.
type ScenarioRecord struct {
	ID       string `json:"id"`
	Domain   string `json:"domain"`
	TaskType string `json:"task_type"`
	Text     string `json:"text"`
}

// LoadScenarioRecords reads a JSONL eval file. It accepts both the extracted
// flat records and raw dataset rows ({messages:[...], metadata:{...}}), in
// which case domain/task_type are pulled from metadata and text is the
// concatenated user turns.
func LoadScenarioRecords(path string) ([]ScenarioRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []ScenarioRecord
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 8<<20)
	line := 0
	for sc.Scan() {
		line++
		raw := strings.TrimSpace(sc.Text())
		if raw == "" {
			continue
		}
		var rec ScenarioRecord
		if err := json.Unmarshal([]byte(raw), &rec); err == nil && (rec.Text != "" || rec.Domain != "") {
			rec.ID = fallbackID(rec.ID, line)
			out = append(out, rec)
			continue
		}
		var row struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
			Metadata struct {
				Domain   string `json:"domain"`
				TaskType string `json:"task_type"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal([]byte(raw), &row); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, line, err)
		}
		var text strings.Builder
		for _, m := range row.Messages {
			if m.Role == "user" {
				text.WriteString(m.Content)
				text.WriteString("\n")
			}
		}
		out = append(out, ScenarioRecord{
			ID:       fallbackID("", line),
			Domain:   row.Metadata.Domain,
			TaskType: row.Metadata.TaskType,
			Text:     text.String(),
		})
	}
	return out, sc.Err()
}

func fallbackID(id string, line int) string {
	if id != "" {
		return id
	}
	return fmt.Sprintf("line-%d", line)
}

// CoverageEvalResult summarizes classifier quality over scenario records.
type CoverageEvalResult struct {
	Total     int            `json:"total"`
	Evaluable int            `json:"evaluable"` // records whose domain maps to a profile
	Hits      int            `json:"hits"`
	Recall    float64        `json:"recall"`
	ByDomain  map[string]int `json:"by_domain"`
	Misses    []string       `json:"misses,omitempty"` // record ids that missed
}

// EvalCoverageClassifier runs ClassifyCoverageProfile over scenario text and
// checks whether the profile expected for the record's domain is among the
// predictions. Records with unmapped domains are counted but not scored.
func EvalCoverageClassifier(records []ScenarioRecord) *CoverageEvalResult {
	res := &CoverageEvalResult{ByDomain: map[string]int{}}
	for _, r := range records {
		res.Total++
		expected := ExpectedProfileForDomain(r.Domain)
		if expected == "" {
			continue
		}
		res.Evaluable++
		res.ByDomain[r.Domain]++
		got := ClassifyCoverageProfile(r.Text + " " + r.Domain)
		found := false
		for _, p := range got {
			if p == expected {
				found = true
				break
			}
		}
		if found {
			res.Hits++
		} else if len(res.Misses) < 50 {
			res.Misses = append(res.Misses, r.ID)
		}
	}
	if res.Evaluable > 0 {
		res.Recall = float64(res.Hits) / float64(res.Evaluable)
	}
	return res
}
