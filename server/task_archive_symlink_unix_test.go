//go:build unix

package server

import (
	"archive/tar"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
	"github.com/klauspost/compress/zstd"
)

const archiveOutsideSecret = "root-only secret outside the payload"

func TestTaskArchiveOpenRootBlocksSymlinkSwap(t *testing.T) {
	base := t.TempDir()
	payload := filepath.Join(base, "payload")
	outside := filepath.Join(base, "keys")
	fill := strings.Repeat("d", len(archiveOutsideSecret))
	for p, body := range map[string]string{
		filepath.Join(payload, "main", "zzz", "a_big"):   "earlier sibling",
		filepath.Join(payload, "main", "zzz", "jwt.key"): fill,
		filepath.Join(outside, "jwt.key"):                archiveOutsideSecret,
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Swap main/zzz directory with a symlink pointing outside right before opening jwt.key!
	taskArchiveBeforeOpenHook = func(name string) {
		if name != "main/zzz/jwt.key" {
			return
		}
		taskArchiveBeforeOpenHook = nil
		zzz := filepath.Join(payload, "main", "zzz")
		_ = os.RemoveAll(zzz)
		_ = os.Symlink(outside, zzz)
	}
	t.Cleanup(func() { taskArchiveBeforeOpenHook = nil })

	archivePath := filepath.Join(base, "archive.tar.zst")
	snap := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42}
	_, _, _, err := writeTaskArchivePackage(archivePath, payload, snap)
	if err == nil {
		// Even if an archive were written, verify outside secret never reached it.
		f, oerr := os.Open(archivePath)
		if oerr != nil {
			t.Fatal(oerr)
		}
		defer f.Close()
		dec, derr := zstd.NewReader(f)
		if derr != nil {
			t.Fatal(derr)
		}
		defer dec.Close()
		tr := tar.NewReader(dec)
		for {
			_, nerr := tr.Next()
			if errors.Is(nerr, io.EOF) {
				break
			}
			if nerr != nil {
				t.Fatal(nerr)
			}
			b, _ := io.ReadAll(tr)
			if strings.Contains(string(b), archiveOutsideSecret) {
				t.Fatal("outside secret leaked into task archive via symlink swap!")
			}
		}
		t.Fatal("expected writeTaskArchivePackage to refuse swapped symlink directory")
	}
}
