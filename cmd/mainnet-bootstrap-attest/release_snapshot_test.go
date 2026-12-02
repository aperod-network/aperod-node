package main

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aperod/aperod/mainnetbootstrap"
)

type snapshotZeroReader struct{}

func (snapshotZeroReader) Read(buffer []byte) (int, error) {
	clear(buffer)
	return len(buffer), nil
}

func TestReleaseStartupSnapshotLargerThanDocumentLimit(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, releaseState)
	if err := os.MkdirAll(state, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(state, "snapshot-v2-1.json.gz")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.New()
	// This opaque gzip fixture tests hashing only, not Mainnet snapshot semantics.
	writer, err := gzip.NewWriterLevel(io.MultiWriter(file, hash), gzip.NoCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.CopyN(writer, snapshotZeroReader{}, 17<<20); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	if err := os.WriteFile(path+".sha256", []byte(digest+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := mainnetbootstrap.FileSHA256(path); err == nil {
		t.Fatal("small public-document limit was weakened")
	}
	if err := checkReleaseStartupSnapshot(root); err != nil {
		t.Fatalf("valid checksum on gzip larger than 16 MiB was rejected: %v", err)
	}
	if err := os.WriteFile(path+".sha256", []byte(strings.Repeat("0", 64)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkReleaseStartupSnapshot(root); err == nil {
		t.Fatal("mismatched large snapshot checksum was accepted")
	}
}

func TestBoundedSnapshotDigestRejectsUnsafeFiles(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "regular")
	if err := os.WriteFile(file, []byte("snapshot"), 0600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(root, "empty")
	if err := os.WriteFile(empty, nil, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "symlink")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name  string
		path  string
		limit int64
	}{
		{"directory", root, 32},
		{"symlink", link, 32},
		{"missing", filepath.Join(root, "absent"), 32},
		{"empty", empty, 32},
		{"oversized", file, 7},
		{"zero limit", file, 0},
		{"excessive limit", file, maxNativeSnapshotBytes + 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := boundedSnapshotSHA256(test.path, test.limit); err == nil {
				t.Fatal("unsafe snapshot input was accepted")
			}
		})
	}
	expected := sha256.Sum256([]byte("snapshot"))
	got, err := boundedSnapshotSHA256(file, 8)
	if err != nil || got != hex.EncodeToString(expected[:]) {
		t.Fatalf("exact-limit positive control failed: digest=%q err=%v", got, err)
	}
}
