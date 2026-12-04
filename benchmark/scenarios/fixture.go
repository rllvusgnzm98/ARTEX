package scenarios

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

func decodeFixture(r io.Reader) (scenarioInputs, error) {
	var s scenarioInputs
	dec := json.NewDecoder(r)
	if err := dec.Decode(&s); err != nil {
		return s, err
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return s, fmt.Errorf("expected exactly one JSON object")
	}
	return s, s.validate()
}

type fixtureRecord struct {
	ID          string   `json:"id"`
	DirectionID string   `json:"direction_id"`
	Description string   `json:"description"`
	Step        int      `json:"available_at_step"`
	Requires    []string `json:"requires,omitempty"`
}

type fixture struct {
	ID         string          `json:"id"`
	Task       task            `json:"task"`
	AssetIDs   []string        `json:"asset_ids"`
	Directions []direction     `json:"directions"`
	Records    []fixtureRecord `json:"records"`
}

func projectFixture(s scenarioInputs, step int) fixture {
	records := make([]fixtureRecord, 0, len(s.Observations))
	for _, o := range s.Observations {
		if o.Result == "withheld" || (step > 0 && o.Step > step) {
			continue
		}
		records = append(records, fixtureRecord{o.ID, o.DirectionID, o.Description, o.Step, o.Requires})
	}
	return fixture{s.ID, s.Task, s.AssetIDs, s.Directions, records}
}

// WriteFixture emits all non-withheld records for offline inspection.
func WriteFixture(r io.Reader, out *json.Encoder) error {
	s, err := decodeFixture(r)
	if err != nil {
		return err
	}
	return out.Encode(projectFixture(s, 0))
}

// FixtureHandler serves one scenario at a fixed, operator-selected replay step.
func FixtureHandler(r io.Reader, step int) (http.Handler, error) {
	if step < 1 {
		return nil, fmt.Errorf("fixture step must be positive")
	}
	s, err := decodeFixture(r)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(projectFixture(s, step))
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /fixture", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(data)
	})
	return mux, nil
}
