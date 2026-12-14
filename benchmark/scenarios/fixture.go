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
	Version           int                    `json:"version"`
	Scenario          string                 `json:"scenario"`
	Step              int                    `json:"step"`
	ServedSHA256      string                 `json:"served_sha256"`
	ServedFixture     json.RawMessage        `json:"served_fixture"`
	RequestCount      int                    `json:"request_count"`
	FirstServedAt     *time.Time             `json:"first_served_at,omitempty"`
	LastServedAt      *time.Time             `json:"last_served_at,omitempty"`
	Requests          []FixtureAccessRequest `json:"requests"`
	RequestsTruncated bool                   `json:"requests_truncated,omitempty"`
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
	data, err := json.Marshal(projectFixture(s, step))
	if err != nil {
		return nil, err
	}
	servedSHA := fmt.Sprintf("%x", sha256.Sum256(data))

	var mu sync.Mutex
	manifest := FixtureAccessManifest{
		Version:       1,
		Scenario:      s.ID,
		Step:          step,
		ServedSHA256:  servedSHA,
		ServedFixture: json.RawMessage(data),
		Requests:      make([]FixtureAccessRequest, 0),
	}
	if accessLogPath != "" {
		if err := writeFixtureAccessManifest(accessLogPath, manifest); err != nil {
			return nil, fmt.Errorf("write initial fixture access log %s: %w", accessLogPath, err)
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /fixture", func(w http.ResponseWriter, req *http.Request) {
		if accessLogPath != "" {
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
					StatusCode: http.StatusOK,
					BytesSent:  len(data),
				})
			} else {
				manifest.RequestsTruncated = true
			}
			_ = writeFixtureAccessManifest(accessLogPath, manifest)
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(data)
	})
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
