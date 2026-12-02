package scenarios

import (
	"encoding/json"
	"io"
)

// WriteFixture emits local data records; it does not serve them on a network.
func WriteFixture(r io.Reader, out *json.Encoder) error {
	s, err := decode(r)
	if err != nil {
		return err
	}
	type record struct {
		ID          string   `json:"id"`
		DirectionID string   `json:"direction_id"`
		Description string   `json:"description"`
		Step        int      `json:"available_at_step"`
		Requires    []string `json:"requires,omitempty"`
	}
	records := make([]record, 0, len(s.Observations))
	for _, o := range s.Observations {
		if o.Result == "withheld" {
			continue
		}
		records = append(records, record{o.ID, o.DirectionID, o.Description, o.Step, o.Requires})
	}
	return out.Encode(struct {
		ID         string      `json:"id"`
		Task       task        `json:"task"`
		Directions []direction `json:"directions"`
		Records    []record    `json:"records"`
	}{s.ID, s.Task, s.Directions, records})
}
