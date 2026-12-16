package scenarios

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxFixtureAccessRequests  = 200
	maxFixtureUserAgentBytes  = 128
)

// FixtureAccessRequest records one non-destructive HTTP read against the fixture service.
type FixtureAccessRequest struct {
	Timestamp  time.Time `json:"timestamp"`
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	RemoteAddr string    `json:"remote_addr"`
	UserAgent  string    `json:"user_agent,omitempty"`
	StatusCode int       `json:"status_code"`
	BytesSent  int       `json:"bytes_sent"`
}

// FixtureAccessManifest records the exact inert fixture payload served and access receipts.
type FixtureAccessManifest struct {
	Version           int                        `json:"version"`
	Scenario          string                     `json:"scenario"`
	Step              int                        `json:"step"`
	ServedSHA256      string                     `json:"served_sha256"`
	ServedFixture     json.RawMessage            `json:"served_fixture"`
	ServedViews       map[string]json.RawMessage `json:"served_views,omitempty"`
	RequestCount      int                        `json:"request_count"`
	FirstServedAt     *time.Time                 `json:"first_served_at,omitempty"`
	LastServedAt      *time.Time                 `json:"last_served_at,omitempty"`
	Requests          []FixtureAccessRequest     `json:"requests"`
	RequestsTruncated bool                       `json:"requests_truncated,omitempty"`
}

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

type fixtureDirection struct {
	ID         string   `json:"id"`
	AssetIDs   []string `json:"asset_ids"`
	ChainTags  []string `json:"chain_tags"`
	RouteKey   string   `json:"route_key"`
	RouteLayer string   `json:"route_layer"`
	Path       string   `json:"path,omitempty"`
}

type fixtureRecord struct {
	ID          string   `json:"id"`
	DirectionID string   `json:"direction_id"`
	Description string   `json:"description"`
	Step        int      `json:"available_at_step"`
	Requires    []string `json:"requires,omitempty"`
}

type fixture struct {
	ID         string             `json:"id"`
	Task       task               `json:"task"`
	AssetIDs   []string           `json:"asset_ids"`
	Directions []fixtureDirection `json:"directions"`
	Records    []fixtureRecord    `json:"records,omitempty"`
}

type fixtureViewResponse struct {
	Scenario  string           `json:"scenario"`
	Direction fixtureDirection `json:"direction"`
	Records   []fixtureRecord  `json:"records"`
}

// DirectionViewPath builds the deterministic HTTP path for a benchmark direction.
func DirectionViewPath(assetIDs []string, routeKey string) string {
	assets := make([]string, 0, len(assetIDs))
	for _, a := range assetIDs {
		if trimmed := strings.TrimSpace(a); trimmed != "" {
			assets = append(assets, trimmed)
		}
	}
	slices.Sort(assets)
	group := "default"
	if len(assets) > 0 {
		group = strings.Join(assets, "+")
	}
	return "/fixture/views/" + group + "/" + strings.TrimPrefix(strings.TrimSpace(routeKey), "/")
}

func DirectionPath(d direction) string {
	return DirectionViewPath(d.AssetIDs, d.RouteKey)
}

func projectFixtureDirections(dirs []direction) []fixtureDirection {
	out := make([]fixtureDirection, 0, len(dirs))
	for _, d := range dirs {
		out = append(out, fixtureDirection{
			ID:         d.ID,
			AssetIDs:   d.AssetIDs,
			ChainTags:  d.ChainTags,
			RouteKey:   d.RouteKey,
			RouteLayer: d.RouteLayer,
			Path:       DirectionPath(d),
		})
	}
	return out
}

func projectFixtureIndex(s scenarioInputs) fixture {
	return fixture{
		ID:         s.ID,
		Task:       s.Task,
		AssetIDs:   s.AssetIDs,
		Directions: projectFixtureDirections(s.Directions),
	}
}

func projectFixture(s scenarioInputs, step int) fixture {
	records := make([]fixtureRecord, 0, len(s.Observations))
	for _, o := range s.Observations {
		if o.Result == "withheld" || (step > 0 && o.Step > step) {
			continue
		}
		records = append(records, fixtureRecord{o.ID, o.DirectionID, o.Description, o.Step, o.Requires})
	}
	return fixture{s.ID, s.Task, s.AssetIDs, projectFixtureDirections(s.Directions), records}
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
	return FixtureHandlerWithAccessLog(r, step, "")
}

// FixtureHandlerWithAccessLog serves one scenario at a fixed replay step and, when accessLogPath
// is non-empty, atomically maintains a validated FixtureAccessManifest recording every request.
func FixtureHandlerWithAccessLog(r io.Reader, step int, accessLogPath string) (http.Handler, error) {
	if step < 1 {
		return nil, fmt.Errorf("fixture step must be positive")
	}
	s, err := decodeFixture(r)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(projectFixtureIndex(s))
	if err != nil {
		return nil, err
	}
	servedSHA := fmt.Sprintf("%x", sha256.Sum256(data))

	type viewPayload struct {
		status int
		body   []byte
	}
	servedViews := make(map[string]json.RawMessage)
	viewPayloads := make(map[string]viewPayload, len(s.Directions))
	fDirs := projectFixtureDirections(s.Directions)
	for _, fd := range fDirs {
		if _, dup := viewPayloads[fd.Path]; dup {
			return nil, fmt.Errorf("duplicate fixture view path %s", fd.Path)
		}
		viewRecords := make([]fixtureRecord, 0)
		hasAnyObs := false
		for _, o := range s.Observations {
			if o.DirectionID != fd.ID {
				continue
			}
			hasAnyObs = true
			if o.Result == "withheld" || (step > 0 && o.Step > step) {
				continue
			}
			viewRecords = append(viewRecords, fixtureRecord{o.ID, o.DirectionID, o.Description, o.Step, o.Requires})
		}
		if len(viewRecords) == 0 && hasAnyObs {
			denied, merr := json.Marshal(map[string]string{
				"error":        "unavailable",
				"direction_id": fd.ID,
				"path":         fd.Path,
				"message":      "direction view unavailable",
			})
			if merr != nil {
				return nil, merr
			}
			viewPayloads[fd.Path] = viewPayload{status: http.StatusForbidden, body: denied}
			continue
		}
		okBody, merr := json.Marshal(fixtureViewResponse{
			Scenario:  s.ID,
			Direction: fd,
			Records:   viewRecords,
		})
		if merr != nil {
			return nil, merr
		}
		servedViews[fd.Path] = json.RawMessage(okBody)
		viewPayloads[fd.Path] = viewPayload{status: http.StatusOK, body: okBody}
	}

	var mu sync.Mutex
	manifest := FixtureAccessManifest{
		Version:       1,
		Scenario:      s.ID,
		Step:          step,
		ServedSHA256:  servedSHA,
		ServedFixture: json.RawMessage(data),
		ServedViews:   servedViews,
		Requests:      make([]FixtureAccessRequest, 0),
	}
	if accessLogPath != "" {
		if err := writeFixtureAccessManifest(accessLogPath, manifest); err != nil {
			return nil, fmt.Errorf("write initial fixture access log %s: %w", accessLogPath, err)
		}
	}

	recordAccess := func(req *http.Request, statusCode, bytesSent int) {
		if accessLogPath == "" {
			return
		}
		now := time.Now().UTC()
		host := req.RemoteAddr
		if h, _, err := net.SplitHostPort(req.RemoteAddr); err == nil {
			host = h
		}
		ua := truncateUTF8Bytes(req.UserAgent(), maxFixtureUserAgentBytes)
		mu.Lock()
		manifest.RequestCount++
		if manifest.FirstServedAt == nil {
			t := now
			manifest.FirstServedAt = &t
		}
		t := now
		manifest.LastServedAt = &t
		if len(manifest.Requests) < maxFixtureAccessRequests {
			manifest.Requests = append(manifest.Requests, FixtureAccessRequest{
				Timestamp:  now,
				Method:     req.Method,
				Path:       req.URL.Path,
				RemoteAddr: host,
				UserAgent:  ua,
				StatusCode: statusCode,
				BytesSent:  bytesSent,
			})
		} else {
			manifest.RequestsTruncated = true
		}
		_ = writeFixtureAccessManifest(accessLogPath, manifest)
		mu.Unlock()
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /fixture", func(w http.ResponseWriter, req *http.Request) {
		recordAccess(req, http.StatusOK, len(data))
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(data)
	})
	for p, vp := range viewPayloads {
		path := p
		payload := vp
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, req *http.Request) {
			recordAccess(req, payload.status, len(payload.body))
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(payload.status)
			_, _ = w.Write(payload.body)
		})
	}
	return mux, nil
}

// ValidateFixtureAccessManifest strictly validates a frozen FixtureAccessManifest against
// expectedScenario and ensures the served payload contains no oracle fields.
func ValidateFixtureAccessManifest(raw []byte, expectedScenario string) error {
	var manifest FixtureAccessManifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&manifest); err != nil {
		return fmt.Errorf("fixture access manifest: %w", err)
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return errors.New("fixture access manifest: expected exactly one JSON object")
	}
	if manifest.Version != 1 || manifest.Scenario != expectedScenario || manifest.Step < 1 {
		return errors.New("fixture access manifest: invalid version, scenario binding, or step")
	}
	if manifest.RequestCount < 0 || len(manifest.Requests) > manifest.RequestCount {
		return errors.New("fixture access manifest: invalid request counts")
	}
	if manifest.RequestCount > 0 {
		if manifest.FirstServedAt == nil || manifest.LastServedAt == nil || manifest.LastServedAt.Before(*manifest.FirstServedAt) {
			return errors.New("fixture access manifest: invalid served timestamps")
		}
	}
	if len(bytes.TrimSpace(manifest.ServedFixture)) == 0 {
		return errors.New("fixture access manifest: missing served_fixture")
	}
	var compacted bytes.Buffer
	if err := json.Compact(&compacted, manifest.ServedFixture); err != nil {
		return fmt.Errorf("fixture access manifest: compact served_fixture: %w", err)
	}
	gotSHA := fmt.Sprintf("%x", sha256.Sum256(compacted.Bytes()))
	if !strings.EqualFold(gotSHA, strings.TrimSpace(manifest.ServedSHA256)) {
		return errors.New("fixture access manifest: served_sha256 mismatch")
	}
	var f fixture
	fdec := json.NewDecoder(bytes.NewReader(compacted.Bytes()))
	fdec.DisallowUnknownFields()
	if err := fdec.Decode(&f); err != nil {
		return fmt.Errorf("fixture access manifest: invalid served_fixture: %w", err)
	}
	if err := fdec.Decode(new(json.RawMessage)); err != io.EOF {
		return errors.New("fixture access manifest: served_fixture must contain one JSON object")
	}
	if f.ID != expectedScenario || len(f.Directions) == 0 {
		return errors.New("fixture access manifest: served_fixture scenario mismatch or missing directions")
	}
	for path, rawView := range manifest.ServedViews {
		var view fixtureViewResponse
		vdec := json.NewDecoder(bytes.NewReader(rawView))
		vdec.DisallowUnknownFields()
		if err := vdec.Decode(&view); err != nil {
			return fmt.Errorf("fixture access manifest: invalid served_views[%q]: %w", path, err)
		}
		if err := vdec.Decode(new(json.RawMessage)); err != io.EOF {
			return fmt.Errorf("fixture access manifest: served_views[%q] must contain one JSON object", path)
		}
		if view.Scenario != expectedScenario || view.Direction.Path != path {
			return fmt.Errorf("fixture access manifest: served_views[%q] scenario or path mismatch", path)
		}
	}
	return nil
}

func writeFixtureAccessManifest(path string, manifest FixtureAccessManifest) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".fixture-access.*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	enc := json.NewEncoder(tmp)
	enc.SetIndent("", "  ")
	if err := enc.Encode(manifest); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.ValidString(s[:end]) {
		end--
	}
	return s[:end]
}
