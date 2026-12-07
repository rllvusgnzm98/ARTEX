package traffic

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHARRoundTripBinaryBlobAndFTS(t *testing.T) {
	src, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()

	binaryResp := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff, 0xfe, 0x01}
	binaryReq := []byte{0x00, 0x01, 0x02, 0x80, 0xff}
	largeTextBody := "LARGE-HAR-NEEDLE-" + strings.Repeat("abcdefghij", (maxInlineBody/10)+50) // > 256 KiB -> blob!

	inputHAR := HAR{
		Log: &HARLog{
			Version: "1.2",
			Creator: HARCreator{Name: "TestBrowser", Version: "1.0"},
			Entries: []HAREntry{
				{
					StartedDateTime: "2026-05-01T10:00:00.789Z",
					Request: HARRequest{
						Method:      "POST",
						URL:         "https://user:secret@app.example.com/api/v1/items/42?mode=full",
						HTTPVersion: "HTTP/1.1",
						Headers: []HARHeader{
							{Name: ":method", Value: "POST"},
							{Name: ":authority", Value: "app.example.com"},
							{Name: "Host", Value: "app.example.com"},
							{Name: "Content-Type", Value: "application/json"},
							{Name: "X-Trace", Value: "one"},
							{Name: "X-Trace", Value: "two"},
						},
						Cookies: []HARCookie{{Name: "sid", Value: "abc123"}},
						PostData: &HARPostData{
							MimeType: "application/json",
							Text:     `{"action":"create","needle":"plain-req-token"}`,
						},
					},
					Response: HARResponse{
						Status:      201,
						StatusText:  "Created",
						HTTPVersion: "HTTP/1.1",
						Headers: []HARHeader{
							{Name: "Content-Type", Value: "application/json; charset=utf-8"},
							{Name: "X-Resp", Value: "ok"},
						},
						Cookies: []HARCookie{{Name: "csrf", Value: "tok", Path: "/", Secure: true, HTTPOnly: true}},
						Content: HARContent{
							MimeType: "application/json; charset=utf-8",
							Text:     `{"id":42,"msg":"plain-resp-marker"}`,
						},
					},
				},
				{
					StartedDateTime: "2026-05-01T10:00:05Z",
					Request: HARRequest{
						Method:      "POST",
						URL:         "https://cdn.example.com/upload",
						HTTPVersion: "HTTP/2.0",
						Headers:     []HARHeader{{Name: "Content-Type", Value: "application/octet-stream"}},
						PostData: &HARPostData{
							MimeType: "application/octet-stream",
							Text:     base64.StdEncoding.EncodeToString(binaryReq),
							Encoding: "base64",
						},
					},
					Response: HARResponse{
						Status:      200,
						HTTPVersion: "HTTP/2.0",
						Headers:     []HARHeader{{Name: "Content-Type", Value: "image/png"}},
						Content: HARContent{
							MimeType: "image/png",
							Text:     base64.StdEncoding.EncodeToString(binaryResp),
							Encoding: "base64",
						},
					},
				},
				{
					StartedDateTime: "2026-05-01T10:00:10Z",
					Request: HARRequest{
						Method:  "POST",
						URL:     "https://app.example.com/form",
						Headers: []HARHeader{},
						PostData: &HARPostData{
							Params: []HARParam{{Name: "a", Value: "1"}, {Name: "b", Value: "two words"}},
						},
					},
					Response: HARResponse{
						Status:  204,
						Headers: []HARHeader{},
						Content: HARContent{},
					},
				},
				{
					StartedDateTime: "2026-05-01T10:00:15Z",
					Request: HARRequest{
						Method:  "GET",
						URL:     "https://blob.example.com/big.txt",
						Headers: []HARHeader{},
					},
					Response: HARResponse{
						Status:  200,
						Headers: []HARHeader{{Name: "Content-Type", Value: "text/plain"}},
						Content: HARContent{
							MimeType: "text/plain",
							Text:     largeTextBody,
						},
					},
				},
			},
		},
	}

	rawIn, err := json.Marshal(inputHAR)
	if err != nil {
		t.Fatal(err)
	}

	res, err := src.ImportHAR(rawIn, HARImportOptions{})
	if err != nil {
		t.Fatalf("ImportHAR: %v", err)
	}
	if res.Imported != 4 || res.Skipped != 0 || res.Failed != 0 || res.Truncated {
		t.Fatalf("ImportHAR result = %+v, want 4/0/0/false", res)
	}

	// Re-importing the exact same HAR must be idempotent (all skipped).
	res2, err := src.ImportHAR(rawIn, HARImportOptions{})
	if err != nil {
		t.Fatalf("re-import HAR: %v", err)
	}
	if res2.Imported != 0 || res2.Skipped != 4 || res2.Failed != 0 {
		t.Fatalf("re-import result = %+v, want 0/4/0", res2)
	}

	allRows, total, err := src.Page(PageQuery{RespMin: -1, RespMax: -1}, 0, 20)
	if err != nil || total != 4 || len(allRows) != 4 {
		t.Fatalf("Page after import = (%d, %d, %v), want (4, 4, nil)", len(allRows), total, err)
	}
	for _, r := range allRows {
		if !strings.HasPrefix(r.ID, "har-") {
			t.Fatalf("expected har- prefix on id %q", r.ID)
		}
		if strings.Contains(r.URL, "secret") || strings.Contains(r.URL, "user:") {
			t.Fatalf("URL userinfo leaked into stored exchange: %q", r.URL)
		}
	}

	// Verify searchable via FTS (both inline body and spilled large text body).
	if rows, tot, err := src.Page(PageQuery{Body: "plain-resp-marker", RespMin: -1, RespMax: -1}, 0, 10); err != nil || tot != 1 || len(rows) != 1 {
		t.Fatalf("FTS search inline body = (%d, %d, %v), want 1", len(rows), tot, err)
	}
	if rows, tot, err := src.Page(PageQuery{Body: "LARGE-HAR-NEEDLE", RespMin: -1, RespMax: -1}, 0, 10); err != nil || tot != 1 || len(rows) != 1 {
		t.Fatalf("FTS search blob body = (%d, %d, %v), want 1", len(rows), tot, err)
	}

	// Verify cookies & form params were reconstructed.
	if rows, _, err := src.Page(PageQuery{Path: "/api/v1/items/", RespMin: -1, RespMax: -1}, 0, 5); err != nil || len(rows) != 1 {
		t.Fatalf("find first exchange: %d %v", len(rows), err)
	} else {
		reqText, respText, err := src.Get(rows[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(reqText, "Cookie: sid=abc123") || strings.Contains(reqText, ":method") {
			t.Fatalf("unexpected request text: %q", reqText)
		}
		if !strings.Contains(respText, "Set-Cookie: csrf=tok; Path=/; Secure; HttpOnly") {
			t.Fatalf("missing reconstructed Set-Cookie: %q", respText)
		}
	}
	if rows, _, err := src.Page(PageQuery{Path: "/form", RespMin: -1, RespMax: -1}, 0, 5); err != nil || len(rows) != 1 {
		t.Fatalf("find form exchange: %d %v", len(rows), err)
	} else {
		reqText, _, err := src.Get(rows[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(reqText, "a=1&b=two+words") {
			t.Fatalf("missing encoded form params: %q", reqText)
		}
	}

	// Verify large body actually spilled to a blob and registered in blob_refs.
	var blobHash string
	var blobRefCount int
	if err := src.DB().QueryRow(`SELECT resp_blob FROM exchange_bodies b JOIN exchanges e ON e.id=b.id WHERE e.host='blob.example.com'`).Scan(&blobHash); err != nil || blobHash == "" {
		t.Fatalf("large body did not spill to blob: hash=%q err=%v", blobHash, err)
	}
	if err := src.DB().QueryRow(`SELECT COUNT(*) FROM blob_refs WHERE hash=?`, blobHash).Scan(&blobRefCount); err != nil || blobRefCount != 1 {
		t.Fatalf("blob_refs count for %s = %d err=%v, want 1", blobHash, blobRefCount, err)
	}

	// Export HAR from src.
	exported, meta, err := src.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{CreatorVersion: "2.3.0"})
	if err != nil {
		t.Fatalf("ExportHAR: %v", err)
	}
	if meta.Exported != 4 || meta.TotalMatched != 4 || meta.Truncated || meta.TruncatedReason != "" {
		t.Fatalf("ExportHAR meta = %+v", meta)
	}
	if exported.Log.Version != "1.2" || exported.Log.Creator.Name != "ARTEX" || exported.Log.Creator.Version != "2.3.0" {
		t.Fatalf("ExportHAR header = %+v", exported.Log)
	}
	if len(exported.Log.Entries) != 4 {
		t.Fatalf("ExportHAR entries = %d, want 4", len(exported.Log.Entries))
	}

	// Verify HAR 1.2 required keys are present with explicit unknown placeholders
	// and serverIPAddress is not fabricated.
	rawExported, err := json.Marshal(exported)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawExported), `"serverIPAddress"`) {
		t.Fatalf("exported HAR invented serverIPAddress")
	}
	var rawDoc map[string]any
	if err := json.Unmarshal(rawExported, &rawDoc); err != nil {
		t.Fatal(err)
	}
	rawLog := rawDoc["log"].(map[string]any)
	rawEntries := rawLog["entries"].([]any)
	firstEntry := rawEntries[0].(map[string]any)
	if got, ok := firstEntry["time"].(float64); !ok || got != 0 {
		t.Fatalf("entry.time = %#v, want 0", firstEntry["time"])
	}
	if cacheObj, ok := firstEntry["cache"].(map[string]any); !ok || len(cacheObj) != 0 {
		t.Fatalf("entry.cache = %#v, want {}", firstEntry["cache"])
	}
	timingsObj, ok := firstEntry["timings"].(map[string]any)
	if !ok || timingsObj["send"] != float64(-1) || timingsObj["wait"] != float64(-1) || timingsObj["receive"] != float64(-1) {
		t.Fatalf("entry.timings = %#v, want {send:-1 wait:-1 receive:-1}", firstEntry["timings"])
	}
	reqObj := firstEntry["request"].(map[string]any)
	if cookies, ok := reqObj["cookies"].([]any); !ok || len(cookies) != 0 {
		t.Fatalf("request.cookies = %#v, want []", reqObj["cookies"])
	}
	if qs, ok := reqObj["queryString"].([]any); !ok || len(qs) != 0 {
		t.Fatalf("request.queryString = %#v, want []", reqObj["queryString"])
	}
	if hs, ok := reqObj["headersSize"].(float64); !ok || hs != -1 {
		t.Fatalf("request.headersSize = %#v, want -1", reqObj["headersSize"])
	}
	respObj := firstEntry["response"].(map[string]any)
	if redir, ok := respObj["redirectURL"].(string); !ok || redir != "" {
		t.Fatalf("response.redirectURL = %#v, want \"\"", respObj["redirectURL"])
	}

	// Verify binary payload survived base64 encoding bit-for-bit.
	binEntry := exported.Log.Entries[1]
	if binEntry.Request.PostData == nil || binEntry.Request.PostData.Encoding != "base64" {
		t.Fatalf("binary request postData not base64: %+v", binEntry.Request.PostData)
	}
	decReq, err := base64.StdEncoding.DecodeString(binEntry.Request.PostData.Text)
	if err != nil || !bytes.Equal(decReq, binaryReq) {
		t.Fatalf("binary request round-trip mismatch: %x vs %x (%v)", decReq, binaryReq, err)
	}
	if binEntry.Response.Content.Encoding != "base64" {
		t.Fatalf("binary response content not base64: %+v", binEntry.Response.Content)
	}
	decResp, err := base64.StdEncoding.DecodeString(binEntry.Response.Content.Text)
	if err != nil || !bytes.Equal(decResp, binaryResp) {
		t.Fatalf("binary response round-trip mismatch: %x vs %x (%v)", decResp, binaryResp, err)
	}

	// Import exported HAR into a fresh store and re-export: output must match byte-for-byte.
	dst, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	dstRes, err := dst.ImportHAR(rawExported, HARImportOptions{})
	if err != nil || dstRes.Imported != 4 || dstRes.Skipped != 0 || dstRes.Failed != 0 {
		t.Fatalf("dst ImportHAR = (%+v, %v), want 4/0/0", dstRes, err)
	}
	dstExported, _, err := dst.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{CreatorVersion: "2.3.0"})
	if err != nil {
		t.Fatal(err)
	}
	rawDst, err := json.Marshal(dstExported)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rawExported, rawDst) {
		t.Fatalf("dst round-trip HAR differs from src export")
	}
}

func TestHARImportValidationDuplicatesAndPartialErrors(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	badDocs := []struct {
		name string
		raw  string
		want string
	}{
		{"empty", "", "empty HAR"},
		{"malformed json", `{"log":`, "malformed JSON"},
		{"trailing garbage", `{"log":{"version":"1.2","entries":[]}} extra`, "trailing content"},
		{"missing log", `{}`, "missing log"},
		{"missing entries", `{"log":{"version":"1.2"}}`, "missing log.entries"},
		{"null entries", `{"log":{"version":"1.2","entries":null}}`, "missing log.entries"},
		{"unsupported version 1.1", `{"log":{"version":"1.1","entries":[]}}`, "unsupported HAR version"},
		{"unsupported version 2.0", `{"log":{"version":"2.0","entries":[]}}`, "unsupported HAR version"},
		{"empty version", `{"log":{"version":"","entries":[]}}`, "unsupported HAR version"},
	}
	for _, tc := range badDocs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tr.ImportHAR([]byte(tc.raw), HARImportOptions{})
			if !errors.Is(err, ErrInvalidHAR) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ImportHAR(%s) err = %v, want ErrInvalidHAR containing %q", tc.name, err, tc.want)
			}
		})
	}

	// Duplicate entries inside one HAR + bad entries (including URL userinfo) mixed with valid ones.
	mixed := `{
		"log": {
			"version": "1.2",
			"entries": [
				{
					"startedDateTime": "2026-05-01T12:00:00Z",
					"request": {"method": "GET", "url": "https://dup.example/a", "headers": []},
					"response": {"status": 200, "headers": [], "content": {"text": "ok"}}
				},
				{
					"startedDateTime": "2026-05-01T12:00:00Z",
					"request": {"method": "GET", "url": "https://dup.example/a", "headers": []},
					"response": {"status": 200, "headers": [], "content": {"text": "ok"}}
				},
				{
					"startedDateTime": "not-a-timestamp",
					"request": {"method": "GET", "url": "https://alice:topsecret@bad.example/ts", "headers": []},
					"response": {"status": 200, "headers": [], "content": {}}
				},
				{
					"startedDateTime": "2026-05-01T12:00:01Z",
					"request": {"method": "GET", "url": "https://bad.example/hdr", "headers": [{"name": "X-Bad", "value": "a\r\nb"}]},
					"response": {"status": 200, "headers": [], "content": {}}
				},
				{
					"startedDateTime": "2026-05-01T12:00:02Z",
					"request": {"method": "GET", "url": "https://bad.example/b64", "headers": []},
					"response": {"status": 200, "headers": [], "content": {"text": "!!!not-base64!!!", "encoding": "base64"}}
				},
				{
					"startedDateTime": "2026-05-01T12:00:03Z",
					"request": {"method": "GET", "url": "https://good.example/b", "headers": []},
					"response": {"status": 200, "headers": [], "content": {"text": "second"}}
				}
			]
		}
	}`
	res, err := tr.ImportHAR([]byte(mixed), HARImportOptions{})
	if err != nil {
		t.Fatalf("mixed ImportHAR: %v", err)
	}
	if res.Imported != 2 || res.Skipped != 1 || res.Failed != 3 || len(res.Errors) != 3 {
		t.Fatalf("mixed ImportHAR result = %+v, want imported=2 skipped=1 failed=3 errors=3", res)
	}
	for _, e := range res.Errors {
		if strings.Contains(e.URL, "topsecret") || strings.Contains(e.Reason, "topsecret") {
			t.Fatalf("import error leaked URL password: %+v", e)
		}
	}

	// Entry cap returns ErrInvalidHAR.
	if _, err := tr.ImportHAR([]byte(mixed), HARImportOptions{MaxEntries: 2}); !errors.Is(err, ErrInvalidHAR) {
		t.Fatalf("MaxEntries exceeded err = %v, want ErrInvalidHAR", err)
	}

	// Byte cap truncates cleanly and reports remaining skipped.
	byteCapHAR := `{
		"log": {
			"version": "1.2",
			"entries": [
				{
					"startedDateTime": "2026-05-01T12:01:00Z",
					"request": {"method": "GET", "url": "https://cap.example/1", "headers": []},
					"response": {"status": 200, "headers": [], "content": {"text": "1234567890"}}
				},
				{
					"startedDateTime": "2026-05-01T12:01:01Z",
					"request": {"method": "GET", "url": "https://cap.example/2", "headers": []},
					"response": {"status": 200, "headers": [], "content": {"text": "1234567890"}}
				}
			]
		}
	}`
	capRes, err := tr.ImportHAR([]byte(byteCapHAR), HARImportOptions{MaxTotalBytes: 15})
	if err != nil {
		t.Fatalf("byte-capped ImportHAR: %v", err)
	}
	if capRes.Imported != 1 || capRes.Skipped != 1 || !capRes.Truncated || len(capRes.Errors) != 1 {
		t.Fatalf("byte-capped ImportHAR = %+v, want imported=1 skipped=1 truncated=true", capRes)
	}
}

func TestHARExportFiltersTruncationAndLegacyFallback(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	insert := func(id string, ts int64, host string, status int, body string) {
		t.Helper()
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, ts, host, "GET", "/"+id, "https://"+host+"/"+id, status, "text/plain", 0, len(body), ""); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body)
VALUES(?,?,?,?,?)`, id, "GET /"+id+" HTTP/1.1\nHost: "+host+"\n", nil, "HTTP/1.1 200 OK\nContent-Type: text/plain\n", []byte(body)); err != nil {
			t.Fatal(err)
		}
	}

	insert("ex-3", 300, "b.example", 200, "third-body")
	insert("ex-1", 100, "a.example", 200, "first-body")
	insert("ex-2", 200, "a.example", 404, "second-body")

	// Legacy on-disk exchange (no exchange_bodies row, non-empty path).
	legacyRel := "legacy.example/GET/ex-legacy"
	if err := os.MkdirAll(filepath.Join(dir, legacyRel), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, legacyRel, "request.http"), []byte("GET /old HTTP/1.1\r\nHost: legacy.example\r\n\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, legacyRel, "response.http"), []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nlegacy-payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, "ex-legacy", 50, "legacy.example", "GET", "/old", "https://legacy.example/old", 200, "text/plain", 0, 14, legacyRel); err != nil {
		t.Fatal(err)
	}

	// Filter by host + status.
	doc, meta, err := tr.ExportHAR(PageQuery{Host: "a.example", Status: "4xx", RespMin: -1, RespMax: -1}, HARExportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if meta.Exported != 1 || meta.TotalMatched != 1 || meta.Truncated || doc.Log.Entries[0].ArtexExchangeID != "ex-2" {
		t.Fatalf("filtered export = (%+v, %+v)", meta, doc.Log.Entries)
	}

	// Chronological order (ts ASC) + legacy fallback.
	docAll, metaAll, err := tr.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if metaAll.Exported != 4 || docAll.Log.Entries[0].ArtexExchangeID != "ex-legacy" ||
		docAll.Log.Entries[0].Response.Content.Text != "legacy-payload" ||
		docAll.Log.Entries[1].ArtexExchangeID != "ex-1" ||
		docAll.Log.Entries[3].ArtexExchangeID != "ex-3" {
		t.Fatalf("chronological/legacy export unexpected: %+v", docAll.Log.Entries)
	}

	// Entry cap truncation.
	docCap, metaCap, err := tr.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{MaxEntries: 2})
	if err != nil {
		t.Fatal(err)
	}
	if !metaCap.Truncated || metaCap.TruncatedReason != "max_entries" || metaCap.Exported != 2 || metaCap.TotalMatched != 4 || !docCap.Log.Truncated || docCap.Log.TotalMatched != 4 {
		t.Fatalf("entry cap = (%+v, %+v)", metaCap, docCap.Log)
	}

	// Raw byte cap truncation.
	docBytes, metaBytes, err := tr.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{MaxTotalBytes: 120})
	if err != nil {
		t.Fatal(err)
	}
	if !metaBytes.Truncated || metaBytes.TruncatedReason != "max_bytes" || metaBytes.Exported >= 4 || !docBytes.Log.Truncated {
		t.Fatalf("byte cap = (%+v, %+v)", metaBytes, docBytes.Log)
	}

	// Marshaled JSON cap truncation.
	docJSON, metaJSON, err := tr.ExportHAR(PageQuery{RespMin: -1, RespMax: -1}, HARExportOptions{MaxJSONBytes: 900})
	if err != nil {
		t.Fatal(err)
	}
	if !metaJSON.Truncated || metaJSON.TruncatedReason != "max_bytes" || metaJSON.Exported >= 4 || !docJSON.Log.Truncated {
		t.Fatalf("json cap = (%+v, %+v)", metaJSON, docJSON.Log)
	}
}
