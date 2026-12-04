package findingprovenance

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

type Map map[int64]string

type File map[string]Map

var scenarioIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

func Read(path string) (File, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("finding provenance: %w", err)
	}
	defer f.Close()
	m, err := decode(f)
	if err != nil {
		return nil, fmt.Errorf("finding provenance: %w", err)
	}
	return m, nil
}

func decode(r io.Reader) (File, error) {
	var data struct {
		Version  int `json:"version"`
		Findings []struct {
			FindingID   int64  `json:"finding_id"`
			ChallengeID string `json:"challenge_id"`
			Scenario    string `json:"scenario"`
		} `json:"findings"`
	}
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&data); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return nil, errors.New("expected a single JSON object")
	}
	if data.Version != 1 || data.Findings == nil {
		return nil, errors.New("expected version 1 and a findings array")
	}
	m := make(File)
	for i, row := range data.Findings {
		if row.FindingID <= 0 || strings.TrimSpace(row.ChallengeID) == "" {
			return nil, fmt.Errorf("findings[%d]: expected a positive integer finding_id and nonblank challenge_id", i)
		}
		if row.Scenario != "" && !scenarioIDPattern.MatchString(row.Scenario) {
			return nil, fmt.Errorf("findings[%d]: invalid scenario %q", i, row.Scenario)
		}
		scope := m[row.Scenario]
		if _, exists := scope[row.FindingID]; exists {
			return nil, fmt.Errorf("duplicate finding_id %d in scenario scope %q", row.FindingID, row.Scenario)
		}
		if scope == nil {
			scope = make(Map)
			m[row.Scenario] = scope
		}
		scope[row.FindingID] = row.ChallengeID
	}
	return m, nil
}

func (m File) HasUnscoped() bool {
	return len(m[""]) != 0
}

func (m File) ForScenario(scenario string) Map {
	if m == nil {
		return nil
	}
	selected := make(Map, len(m[""])+len(m[scenario]))
	for id, challenge := range m[""] {
		selected[id] = challenge
	}
	for id, challenge := range m[scenario] {
		selected[id] = challenge
	}
	return selected
}

func (m File) IDs() []int64 {
	if m == nil {
		return nil
	}
	unique := make(map[int64]struct{})
	for _, scope := range m {
		for id := range scope {
			unique[id] = struct{}{}
		}
	}
	ids := make([]int64, 0, len(unique))
	for id := range unique {
		ids = append(ids, id)
	}
	return ids
}
