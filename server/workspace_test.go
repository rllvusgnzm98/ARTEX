package server

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkspaceRefusesSymlinkEscapeAndAllowsCRUD(t *testing.T) {
	wsDir := t.TempDir()
	outside := t.TempDir()
	secretPath := filepath.Join(outside, "jwt.key")
	if err := os.WriteFile(secretPath, []byte("TOPSECRET-JWT-KEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretPath, filepath.Join(wsDir, "link_secret")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(wsDir, "link_dir")); err != nil {
		t.Fatal(err)
	}

	srv := &Server{m: &Manager{dir: wsDir}}

	doReq := func(method, target string, body []byte, contentType string) *httptest.ResponseRecorder {
		t.Helper()
		var req *http.Request
		if body != nil {
			req = httptest.NewRequest(method, target, bytes.NewReader(body))
		} else {
			req = httptest.NewRequest(method, target, nil)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		rec := httptest.NewRecorder()
		switch {
		case strings.HasPrefix(target, "/api/workspace/list"):
			srv.wsList(rec, req)
		case strings.HasPrefix(target, "/api/workspace/read"):
			srv.wsRead(rec, req)
		case strings.HasPrefix(target, "/api/workspace/write"):
			srv.wsWrite(rec, req)
		case strings.HasPrefix(target, "/api/workspace/mkdir"):
			srv.wsMkdir(rec, req)
		case strings.HasPrefix(target, "/api/workspace/delete"):
			srv.wsDelete(rec, req)
		case strings.HasPrefix(target, "/api/workspace/download"):
			srv.wsDownload(rec, req)
		case strings.HasPrefix(target, "/api/workspace/upload"):
			srv.wsUpload(rec, req)
		default:
			t.Fatalf("unknown target: %s", target)
		}
		return rec
	}

	// 1. Symlink escape rejections across all 7 handlers.
	for _, tc := range []struct {
		name   string
		method string
		target string
		body   string
	}{
		{"list-dir-symlink", "GET", "/api/workspace/list?path=link_dir", ""},
		{"read-file-symlink", "GET", "/api/workspace/read?path=link_secret", ""},
		{"read-through-dir-symlink", "GET", "/api/workspace/read?path=link_dir/jwt.key", ""},
		{"read-traversal", "GET", "/api/workspace/read?path=../../etc/passwd", ""},
		{"download-file-symlink", "GET", "/api/workspace/download?path=link_secret", ""},
		{"download-through-dir-symlink", "GET", "/api/workspace/download?path=link_dir/jwt.key", ""},
		{"write-file-symlink", "POST", "/api/workspace/write", `{"path":"link_secret","content":"pwned"}`},
		{"write-through-dir-symlink", "POST", "/api/workspace/write", `{"path":"link_dir/planted.txt","content":"pwned"}`},
		{"mkdir-through-dir-symlink", "POST", "/api/workspace/mkdir", `{"path":"link_dir/newdir"}`},
		{"delete-through-dir-symlink", "DELETE", "/api/workspace/delete?path=link_dir/jwt.key", ""},
	} {
		var bodyBytes []byte
		ct := ""
		if tc.body != "" {
			bodyBytes = []byte(tc.body)
			ct = "application/json"
		}
		rec := doReq(tc.method, tc.target, bodyBytes, ct)
		if rec.Code == 200 {
			t.Errorf("%s unexpectedly succeeded (200): %s", tc.name, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "TOPSECRET-JWT-KEY") {
			t.Errorf("%s leaked outside secret: %s", tc.name, rec.Body.String())
		}
	}

	// Upload through escaping dir symlink or overwriting escaping file symlink must fail.
	uploadBody := func(filename, content string) ([]byte, string) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, err := mw.CreateFormFile("file", filename)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
		if err := mw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes(), mw.FormDataContentType()
	}
	ub, uct := uploadBody("planted_upload.txt", "pwned")
	if rec := doReq("POST", "/api/workspace/upload?path=link_dir", ub, uct); rec.Code == 200 {
		t.Fatalf("upload through symlink dir unexpectedly succeeded: %s", rec.Body.String())
	}
	ub2, uct2 := uploadBody("link_secret", "pwned")
	if rec := doReq("POST", "/api/workspace/upload?path=", ub2, uct2); rec.Code == 200 {
		t.Fatalf("upload over symlink file unexpectedly succeeded: %s", rec.Body.String())
	}

	// Confirm outside directory was never modified.
	if got, _ := os.ReadFile(secretPath); string(got) != "TOPSECRET-JWT-KEY\n" {
		t.Fatalf("outside secret modified: %q", got)
	}
	if _, err := os.Stat(filepath.Join(outside, "planted.txt")); err == nil {
		t.Fatal("planted.txt created outside workspace")
	}
	if _, err := os.Stat(filepath.Join(outside, "planted_upload.txt")); err == nil {
		t.Fatal("planted_upload.txt created outside workspace")
	}
	if _, err := os.Stat(filepath.Join(outside, "newdir")); err == nil {
		t.Fatal("newdir created outside workspace")
	}

	// 2. Normal CRUD operations still work inside workspace.
	if rec := doReq("POST", "/api/workspace/mkdir", []byte(`{"path":"sub/deep"}`), "application/json"); rec.Code != 200 {
		t.Fatalf("mkdir failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq("POST", "/api/workspace/write", []byte(`{"path":"sub/deep/hello.txt","content":"hello workspace"}`), "application/json"); rec.Code != 200 {
		t.Fatalf("write failed: %d %s", rec.Code, rec.Body.String())
	}
	rec := doReq("GET", "/api/workspace/list?path="+url.QueryEscape("sub/deep"), nil, "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "hello.txt") {
		t.Fatalf("list failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq("GET", "/api/workspace/read?path="+url.QueryEscape("sub/deep/hello.txt"), nil, "")
	if rec.Code != 200 {
		t.Fatalf("read failed: %d %s", rec.Code, rec.Body.String())
	}
	var readResp struct {
		Content string `json:"content"`
		Binary  bool   `json:"binary"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &readResp); err != nil || readResp.Binary || readResp.Content != "hello workspace" {
		t.Fatalf("unexpected read response: %s (%v)", rec.Body.String(), err)
	}
	rec = doReq("GET", "/api/workspace/download?path="+url.QueryEscape("sub/deep/hello.txt"), nil, "")
	if rec.Code != 200 || rec.Body.String() != "hello workspace" {
		t.Fatalf("download failed: %d %q", rec.Code, rec.Body.String())
	}
	ub3, uct3 := uploadBody("up.txt", "uploaded-body")
	if rec := doReq("POST", "/api/workspace/upload?path=sub", ub3, uct3); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"uploaded":1`) {
		t.Fatalf("upload failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = doReq("GET", "/api/workspace/read?path=sub/up.txt", nil, "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "uploaded-body") {
		t.Fatalf("read uploaded failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq("DELETE", "/api/workspace/delete?path=sub/up.txt", nil, ""); rec.Code != 200 {
		t.Fatalf("delete failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := doReq("GET", "/api/workspace/read?path=sub/up.txt", nil, ""); rec.Code != 404 {
		t.Fatalf("deleted file still readable: %d %s", rec.Code, rec.Body.String())
	}
}
