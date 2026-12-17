package server

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

// Workspace file manager — browse / view / edit / download / upload / delete the
// shared work dir (s.m.dir), where all agents write their artifacts. Every path is
// confined to the work dir root via os.OpenRoot so neither lexical ".." traversal
// nor symlinks can escape s.m.dir. All routes sit behind requireAuth (see Handler()).

const (
	maxWorkspaceRead   = 2 << 20   // 2 MiB: files bigger than this aren't inlined for view/edit (download instead)
	maxWorkspaceUpload = 512 << 20 // 512 MiB per upload request
)

func (s *Server) wsOpenRoot() (*os.Root, error) {
	if s.m == nil || strings.TrimSpace(s.m.dir) == "" {
		return nil, errors.New("workspace dir not configured")
	}
	return os.OpenRoot(filepath.Clean(s.m.dir))
}

// wsRelPath normalizes a user-supplied workspace path into an os.Root-relative
// path ("." for the root itself). Rejects any ".." traversal or absolute path.
func wsRelPath(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.TrimLeft(trimmed, "/\\")
	if trimmed == "" || trimmed == "." {
		return ".", true
	}
	for _, part := range strings.Split(filepath.ToSlash(trimmed), "/") {
		if part == ".." {
			return "", false
		}
	}
	clean := filepath.Clean(filepath.FromSlash(trimmed))
	if clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) || filepath.IsAbs(clean) {
		return "", false
	}
	return clean, true
}

// wsRelFormat renders an os.Root-relative path as a forward-slash API path.
func wsRelFormat(rel string) string {
	if rel == "" || rel == "." {
		return ""
	}
	return filepath.ToSlash(rel)
}

func isWorkspaceEscapeErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, fs.ErrInvalid) || errors.Is(err, fs.ErrPermission) {
		return true
	}
	return strings.Contains(err.Error(), "escapes")
}

func wsWriteRootErr(w http.ResponseWriter, notFoundStatus int, notFoundMsg string, err error) {
	if errors.Is(err, fs.ErrNotExist) {
		writeErr(w, notFoundStatus, notFoundMsg)
		return
	}
	if isWorkspaceEscapeErr(err) {
		writeErr(w, 400, "非法路径")
		return
	}
	writeErr(w, 500, err.Error())
}

type wsEntry struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	Dir   bool   `json:"dir"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"` // unix millis
}

// GET /api/workspace/list?path=<rel>
func (s *Server) wsList(w http.ResponseWriter, r *http.Request) {
	rel, ok := wsRelPath(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "非法路径")
		return
	}
	root, err := s.wsOpenRoot()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer root.Close()
	fi, err := root.Stat(rel)
	if err != nil {
		wsWriteRootErr(w, 404, "路径不存在", err)
		return
	}
	if !fi.IsDir() {
		writeErr(w, 400, "不是目录")
		return
	}
	f, err := root.Open(rel)
	if err != nil {
		wsWriteRootErr(w, 404, "路径不存在", err)
		return
	}
	ents, err := f.ReadDir(-1)
	f.Close()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]wsEntry, 0, len(ents))
	for _, e := range ents {
		info, err := e.Info()
		if err != nil {
			continue
		}
		entryRel := e.Name()
		if rel != "." {
			entryRel = filepath.Join(rel, e.Name())
		}
		out = append(out, wsEntry{
			Name:  e.Name(),
			Path:  wsRelFormat(entryRel),
			Dir:   e.IsDir(),
			Size:  info.Size(),
			MTime: info.ModTime().UnixMilli(),
		})
	}
	// 目录在前，各自按名称排序。
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dir != out[j].Dir {
			return out[i].Dir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	writeJSON(w, 200, map[string]any{"path": wsRelFormat(rel), "entries": out})
}

// GET /api/workspace/read?path=<rel> — inline text for view/edit. Binary or oversize
// files return {binary:true}/{too_large:true} with no content (use download instead).
func (s *Server) wsRead(w http.ResponseWriter, r *http.Request) {
	rel, ok := wsRelPath(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "非法路径")
		return
	}
	root, err := s.wsOpenRoot()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer root.Close()
	f, err := root.Open(rel)
	if err != nil {
		wsWriteRootErr(w, 404, "文件不存在", err)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if fi.IsDir() {
		writeErr(w, 400, "是目录，不能作为文件读取")
		return
	}
	if !fi.Mode().IsRegular() {
		writeErr(w, 400, "非常规文件")
		return
	}
	if fi.Size() > maxWorkspaceRead {
		writeJSON(w, 200, map[string]any{"path": wsRelFormat(rel), "size": fi.Size(), "too_large": true, "binary": true})
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, maxWorkspaceRead+1))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if int64(len(data)) > maxWorkspaceRead {
		writeJSON(w, 200, map[string]any{"path": wsRelFormat(rel), "size": int64(len(data)), "too_large": true, "binary": true})
		return
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		writeJSON(w, 200, map[string]any{"path": wsRelFormat(rel), "size": fi.Size(), "binary": true})
		return
	}
	writeJSON(w, 200, map[string]any{"path": wsRelFormat(rel), "size": fi.Size(), "binary": false, "content": string(data)})
}

// POST /api/workspace/write  {path, content} — create/overwrite a text file.
func (s *Server) wsWrite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rel, ok := wsRelPath(req.Path)
	if !ok || rel == "." {
		writeErr(w, 400, "非法路径")
		return
	}
	root, err := s.wsOpenRoot()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer root.Close()
	if lfi, lerr := root.Lstat(rel); lerr == nil {
		if lfi.Mode()&os.ModeSymlink != 0 {
			writeErr(w, 400, "非法路径")
			return
		}
		if lfi.IsDir() {
			writeErr(w, 400, "目标是目录")
			return
		}
	} else if !errors.Is(lerr, fs.ErrNotExist) {
		wsWriteRootErr(w, 400, "非法路径", lerr)
		return
	}
	if fi, err := root.Stat(rel); err == nil && fi.IsDir() {
		writeErr(w, 400, "目标是目录")
		return
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		wsWriteRootErr(w, 400, "非法路径", err)
		return
	}
	if dir := filepath.Dir(rel); dir != "." {
		if err := root.MkdirAll(dir, 0o755); err != nil {
			wsWriteRootErr(w, 400, "非法路径", err)
			return
		}
	}
	if err := root.WriteFile(rel, []byte(req.Content), 0o644); err != nil {
		wsWriteRootErr(w, 400, "非法路径", err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": wsRelFormat(rel)})
}

// POST /api/workspace/mkdir  {path}
func (s *Server) wsMkdir(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rel, ok := wsRelPath(req.Path)
	if !ok || rel == "." {
		writeErr(w, 400, "非法路径")
		return
	}
	root, err := s.wsOpenRoot()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer root.Close()
	if err := root.MkdirAll(rel, 0o755); err != nil {
		wsWriteRootErr(w, 400, "非法路径", err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": wsRelFormat(rel)})
}

// DELETE /api/workspace/delete?path=<rel> — removes a file or a directory tree
// (confined to the work dir; the root itself can't be deleted).
func (s *Server) wsDelete(w http.ResponseWriter, r *http.Request) {
	rel, ok := wsRelPath(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "非法路径")
		return
	}
	if rel == "." {
		writeErr(w, 400, "不能删除工作区根目录")
		return
	}
	root, err := s.wsOpenRoot()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer root.Close()
	if _, err := root.Lstat(rel); err != nil {
		wsWriteRootErr(w, 404, "路径不存在", err)
		return
	}
	if err := root.RemoveAll(rel); err != nil {
		wsWriteRootErr(w, 404, "路径不存在", err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /api/workspace/download?path=<rel> — stream a file as an attachment.
func (s *Server) wsDownload(w http.ResponseWriter, r *http.Request) {
	rel, ok := wsRelPath(r.URL.Query().Get("path"))
	if !ok || rel == "." {
		writeErr(w, 400, "非法路径")
		return
	}
	root, err := s.wsOpenRoot()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer root.Close()
	f, err := root.Open(rel)
	if err != nil {
		wsWriteRootErr(w, 404, "文件不存在", err)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		writeErr(w, 404, "文件不存在")
		return
	}
	name := filepath.Base(rel)
	// RFC 5987 filename* keeps non-ASCII names intact; plain filename is the fallback.
	w.Header().Set("Content-Disposition", "attachment; filename=\""+sanitizeFilename(name)+"\"; filename*=UTF-8''"+url.PathEscape(name))
	http.ServeContent(w, r, name, fi.ModTime(), f)
}

// POST /api/workspace/upload?path=<dir> — multipart form field "file" (one or more).
func (s *Server) wsUpload(w http.ResponseWriter, r *http.Request) {
	dirRel, ok := wsRelPath(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "非法路径")
		return
	}
	root, err := s.wsOpenRoot()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer root.Close()
	fi, err := root.Stat(dirRel)
	if err != nil {
		wsWriteRootErr(w, 400, "目标目录不存在", err)
		return
	}
	if !fi.IsDir() {
		writeErr(w, 400, "目标目录不存在")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWorkspaceUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, "解析上传失败或超出大小限制："+err.Error())
		return
	}
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, "缺少上传文件(表单字段 file)")
		return
	}
	saved := 0
	for _, hdr := range files {
		name := filepath.Base(hdr.Filename) // strip any path component
		if name == "" || name == "." || name == ".." {
			continue
		}
		destRel := name
		if dirRel != "." {
			destRel = filepath.Join(dirRel, name)
		}
		if lfi, lerr := root.Lstat(destRel); lerr == nil && lfi.Mode()&os.ModeSymlink != 0 {
			writeErr(w, 400, "非法路径")
			return
		}
		if err := saveUploadInRoot(hdr, root, destRel); err != nil {
			if isWorkspaceEscapeErr(err) {
				writeErr(w, 400, "非法路径")
			} else {
				writeErr(w, 500, err.Error())
			}
			return
		}
		saved++
	}
	writeJSON(w, 200, map[string]any{"uploaded": saved})
}

func saveUploadInRoot(hdr *multipart.FileHeader, root *os.Root, destRel string) error {
	src, err := hdr.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := root.OpenFile(destRel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, src)
	return err
}

func saveUpload(hdr *multipart.FileHeader, dest string) error {
	src, err := hdr.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, src)
	return err
}

// sanitizeFilename strips characters unsafe for a Content-Disposition filename token.
func sanitizeFilename(name string) string {
	name = strings.ReplaceAll(name, "\"", "")
	name = strings.ReplaceAll(name, "\\", "")
	name = strings.ReplaceAll(name, "\n", "")
	name = strings.ReplaceAll(name, "\r", "")
	return name
}
