package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/traffic"
)

// maxReplayRequestBytes bounds the replay request body (JSON, with the payload
// possibly base64-encoded); traffic.Replay applies its own body limit after
// decoding.
const maxReplayRequestBytes = 16 << 20

// registerTrafficWorkbenchRoutes registers the Traffic Workbench HTTP endpoints
// (Repeater replay, HAR 1.2 import/export, and external capture ingest) on the
// authenticated /api mux.
func (s *Server) registerTrafficWorkbenchRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/traffic/replay", s.replayTraffic)
	mux.HandleFunc("POST /api/traffic/import/har", s.importTrafficHAR)
	mux.HandleFunc("GET /api/traffic/export/har", s.exportTrafficHAR)
	mux.HandleFunc("POST /api/traffic/ingest", s.ingestTraffic)
}

// replayTraffic sends an edited request through the recording proxy and returns
// the response; the proxy records the exchange like any other and continues to
// enforce the configured host gate, upstream egress proxy, and per-host pacer.
//
// Operator-only: this is the equivalent of pointing a browser at the proxy, and
// no agent tool exposes it.
func (s *Server) replayTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic disabled")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxReplayRequestBytes)
	var body struct {
		Method     string                 `json:"method"`
		URL        string                 `json:"url"`
		Headers    []traffic.ReplayHeader `json:"headers"`
		Body       string                 `json:"body"`
		BodyBase64 bool                   `json:"body_base64"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "replay request too large")
			return
		}
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	payload := []byte(body.Body)
	if body.BodyBase64 {
		decoded, err := base64.StdEncoding.DecodeString(body.Body)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "body is not valid base64: "+err.Error())
			return
		}
		payload = decoded
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	res, err := tr.Replay(ctx, traffic.ReplayRequest{
		Method:  body.Method,
		URL:     body.URL,
		Headers: body.Headers,
		Body:    payload,
	})
	switch {
	case errors.Is(err, traffic.ErrReplayTooLarge):
		writeErr(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	case errors.Is(err, traffic.ErrReplayInvalid):
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	case errors.Is(err, context.DeadlineExceeded):
		writeErr(w, http.StatusGatewayTimeout, "replay timed out")
		return
	case err != nil:
		msg := config.RedactURLsInText(config.ScrubURLValue(err.Error(), s.m.GlobalProxy()))
		writeErr(w, http.StatusBadGateway, msg)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      res.Status,
		"headers":     res.Headers,
		"raw":         res.Raw,
		"duration_ms": res.DurationMS,
		"truncated":   res.Truncated,
		"recorded":    res.Recorded,
	})
}
