package findingprovenance

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

type Map map[int64]string

func Read(path string) (Map, error) {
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

func decode(r io.Reader) (Map, error) {
	var data struct {
		Version  int `json:"version"`
		Findings []struct {
			FindingID   int64  `json:"finding_id"`
			ChallengeID string `json:"challenge_id"`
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
	m := make(Map, len(data.Findings))
	for i, row := range data.Findings {
		if row.FindingID <= 0 || strings.TrimSpace(row.ChallengeID) == "" {
			return nil, fmt.Errorf("findings[%d]: expected a positive integer finding_id and nonblank challenge_id", i)
		}
		if _, exists := m[row.FindingID]; exists {
			return nil, fmt.Errorf("duplicate finding_id %d", row.FindingID)
		}
		m[row.FindingID] = row.ChallengeID
	}
	return m, nil
}

func (m Map) IDs() []int64 {
	if m == nil {
		return nil
	}
	ids := make([]int64, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	return ids
}
