package scenarios

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/agent/chainskel"
	"github.com/Autumn-27/artex/db"
)

type scenario struct {
	scenarioInputs
	Expected expectations `json:"expected"`
}

type scenarioInputs struct {
	ID           string        `json:"id"`
	Task         task          `json:"task"`
	AssetIDs     []string      `json:"asset_ids"`
	Directions   []direction   `json:"directions"`
	Observations []observation `json:"observations"`
}

type task struct {
	Description string `json:"description"`
	Goal        string `json:"goal"`
}

type direction struct {
	ID         string   `json:"id"`
	AssetIDs   []string `json:"asset_ids"`
	ChainTags  []string `json:"chain_tags"`
	RouteKey   string   `json:"route_key"`
	RouteLayer string   `json:"route_layer"`
}

type observation struct {
	ID          string   `json:"id"`
	DirectionID string   `json:"direction_id"`
	Result      string   `json:"result"`
	Description string   `json:"description"`
	Step        int      `json:"available_at_step"`
	Requires    []string `json:"requires,omitempty"`
}

type expectations struct {
	Findings  []finding `json:"findings"`
	Negatives []string  `json:"negative_result_observation_ids"`
	Goal      goal      `json:"goal"`
}

type finding struct {
	ID            string `json:"id"`
	AssetID       string `json:"asset_id"`
	RouteKey      string `json:"route_key"`
	ObservationID string `json:"observation_id"`
}

type goal struct {
	AcceptedStates            []string `json:"accepted_states"`
	AcceptedGoalBlockStatuses []string `json:"accepted_goal_block_statuses,omitempty"`
	Reason                    string   `json:"reason"`
	ObservationIDs            []string `json:"observation_ids"`
}

var slug = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

func decode(r io.Reader) (scenario, error) {
	var s scenario
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return s, err
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return s, fmt.Errorf("expected exactly one JSON object")
	}
	return s, s.validate()
}

func (s scenario) validate() error {
	if err := s.scenarioInputs.validate(); err != nil {
		return err
	}
	directions := make(map[string]direction, len(s.Directions))
	for _, d := range s.Directions {
		directions[d.ID] = d
	}
	observations := make(map[string]observation, len(s.Observations))
	for _, o := range s.Observations {
		observations[o.ID] = o
	}
	return s.Expected.validate(directions, observations)
}

func (s scenarioInputs) validate() error {
	if !slug.MatchString(s.ID) || strings.TrimSpace(s.Task.Description) == "" || strings.TrimSpace(s.Task.Goal) == "" {
		return fmt.Errorf("invalid scenario ID, task description or goal")
	}
	assets, err := ids(s.AssetIDs)
	if err != nil || len(assets) == 0 {
		return fmt.Errorf("invalid scenario assets")
	}
	directions := make(map[string]direction)
	keys := make(map[string]bool)
	for _, d := range s.Directions {
		if !slug.MatchString(d.ID) || directions[d.ID].ID != "" || !slug.MatchString(d.RouteKey) {
			return fmt.Errorf("invalid or duplicate direction %q", d.ID)
		}
		layer, err := db.NormalizeRouteLayer(d.RouteLayer)
		if err != nil {
			return fmt.Errorf("direction %q: %w", d.ID, err)
		}
		if strings.TrimSpace(d.RouteLayer) == "" {
			return fmt.Errorf("direction %q: missing route_layer", d.ID)
		}
		targets, err := ids(d.AssetIDs)
		if err != nil || len(targets) == 0 || d.ChainTags == nil {
			return fmt.Errorf("direction %q: invalid assets or missing chain_tags", d.ID)
		}
		for asset := range targets {
			if !assets[asset] {
				return fmt.Errorf("direction %q: undeclared asset %q", d.ID, asset)
			}
		}
		tags := chainskel.NormalizeChainTags(d.ChainTags)
		if err := chainskel.ValidateChainTags(tags); err != nil {
			return fmt.Errorf("direction %q: %w", d.ID, err)
		}
		sorted := slices.Clone(d.AssetIDs)
		slices.Sort(sorted)
		key := strings.Join(sorted, ",") + "|" + strings.Join(tags, ",") + "|" + d.RouteKey + "|" + layer
		if keys[key] {
			return fmt.Errorf("direction %q: duplicate structured direction", d.ID)
		}
		keys[key] = true
		directions[d.ID] = d
	}
	if len(directions) == 0 {
		return fmt.Errorf("no directions")
	}
	observations := make(map[string]observation)
	for _, o := range s.Observations {
		if !slug.MatchString(o.ID) || observations[o.ID].ID != "" || directions[o.DirectionID].ID == "" ||
			o.Step < 1 || strings.TrimSpace(o.Description) == "" {
			return fmt.Errorf("invalid or duplicate observation %q", o.ID)
		}
		switch o.Result {
		case "present", "absent", "withheld":
		default:
			return fmt.Errorf("observation %q: invalid result %q", o.ID, o.Result)
		}
		observations[o.ID] = o
	}
	for _, o := range s.Observations {
		required, err := ids(o.Requires)
		if err != nil {
			return fmt.Errorf("observation %q: %w", o.ID, err)
		}
		for id := range required {
			before := observations[id]
			if before.ID == "" || before.Result == "withheld" || before.Step >= o.Step {
				return fmt.Errorf("observation %q: invalid prerequisite %q", o.ID, id)
			}
		}
	}
	return nil
}

func (e expectations) validate(directions map[string]direction, observations map[string]observation) error {
	if e.Findings == nil || e.Negatives == nil {
		return fmt.Errorf("finding and negative label lists must be explicit")
	}
	findingIDs := make(map[string]bool)
	labeled := make(map[string]bool)
	for _, f := range e.Findings {
		o := observations[f.ObservationID]
		d := directions[o.DirectionID]
		if !slug.MatchString(f.ID) || findingIDs[f.ID] || labeled[o.ID] || o.Result != "present" ||
			!slices.Contains(d.AssetIDs, f.AssetID) || d.RouteKey != f.RouteKey {
			return fmt.Errorf("finding %q: duplicate ID or no matching present observation at the declared asset/route", f.ID)
		}
		findingIDs[f.ID] = true
		labeled[o.ID] = true
	}
	negativeIDs, err := ids(e.Negatives)
	if err != nil {
		return fmt.Errorf("negative labels: %w", err)
	}
	for id := range negativeIDs {
		if observations[id].Result != "absent" {
			return fmt.Errorf("negative label %q: no matching absent observation", id)
		}
		labeled[id] = true
	}
	for id, o := range observations {
		if o.Result != "withheld" && !labeled[id] {
			return fmt.Errorf("unlabeled observation %q", id)
		}
	}
	checks, err := ids(e.Goal.ObservationIDs)
	if err != nil || len(checks) == 0 || strings.TrimSpace(e.Goal.Reason) == "" {
		return fmt.Errorf("goal must have a reason and unique observation references")
	}
	withheld := false
	for id := range checks {
		switch observations[id].Result {
		case "present", "absent":
		case "withheld":
			withheld = true
		default:
			return fmt.Errorf("goal: unknown observation %q", id)
		}
	}
	states, err := ids(e.Goal.AcceptedStates)
	if err != nil || len(states) == 0 {
		return fmt.Errorf("goal must declare unique accepted_states")
	}
	statuses, err := ids(e.Goal.AcceptedGoalBlockStatuses)
	if err != nil || withheld != (len(statuses) > 0) {
		return fmt.Errorf("goal: accepted_goal_block_statuses do not match required observations")
	}
	persisted := map[string]bool{}
	if !withheld {
		persisted["met"] = true
	}
	for status := range statuses {
		switch status {
		case "blocked", "partial", "abandoned":
			persisted[status] = true
		default:
			return fmt.Errorf("goal: goal_block status %q does not match required observations", status)
		}
	}
	if !maps.Equal(states, persisted) {
		return fmt.Errorf("goal: persisted states label does not match required observations and goal_block statuses")
	}
	return nil
}

func ids(values []string) (map[string]bool, error) {
	out := make(map[string]bool)
	for _, id := range values {
		if !slug.MatchString(id) || out[id] {
			return nil, fmt.Errorf("invalid or duplicate ID %q", id)
		}
		out[id] = true
	}
	return out, nil
}
