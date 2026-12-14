//go:build linux

package p2p_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aperod/aperod/p2p"
)

func TestLoadOrSaveP2PIdentityRejectsUnsafePermissions(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "p2p_identity.key")
	if _, _, _, err := p2p.LoadOrSaveP2PIdentity(keyPath, false); err != nil {
		t.Fatalf("create identity: %v", err)
	}
	if err := os.Chmod(keyPath, 0644); err != nil {
		t.Fatalf("make identity permissions unsafe: %v", err)
	}

	if _, _, _, err := p2p.LoadOrSaveP2PIdentity(keyPath, false); err == nil || !strings.Contains(err.Error(), "mode 0600") {
		t.Fatalf("expected unsafe permissions to be rejected, got %v", err)
	}
}

func TestLoadOrSaveP2PIdentityRejectsWrongOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing file owner requires root")
	}

	keyPath := filepath.Join(t.TempDir(), "p2p_identity.key")
	if _, _, _, err := p2p.LoadOrSaveP2PIdentity(keyPath, false); err != nil {
		t.Fatalf("create identity: %v", err)
	}
	if err := os.Chown(keyPath, 1, -1); err != nil {
		t.Fatalf("change test file owner: %v", err)
	}

	if _, _, _, err := p2p.LoadOrSaveP2PIdentity(keyPath, false); err == nil || !strings.Contains(err.Error(), "owned by the node process user") {
		t.Fatalf("expected wrong owner to be rejected, got %v", err)
	}
}

func TestLoadOrSaveP2PIdentityAtomicWriteAndRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "p2p_identity.key")

	_, fp1, isNew, err := p2p.LoadOrSaveP2PIdentity(keyPath, false)
	if err != nil {
		t.Fatalf("create identity: %v", err)
	}
	if !isNew {
		t.Fatalf("expected isNew=true on first create")
	}
	info, err := os.Lstat(keyPath)
	if err != nil {
		t.Fatalf("lstat created key: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("created key mode = %04o, want 0600", info.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("leftover temp file after atomic write: %s", e.Name())
		}
	}

	// Reload returns the exact same fingerprint.
	_, fp2, isNew2, err := p2p.LoadOrSaveP2PIdentity(keyPath, false)
	if err != nil || isNew2 || fp2 != fp1 {
		t.Fatalf("reload identity: fp=%q want %q isNew=%v err=%v", fp2, fp1, isNew2, err)
	}

	// Symlink at keyPath must be rejected for both load and reset.
	symTarget := filepath.Join(dir, "outside.key")
	if err := os.WriteFile(symTarget, []byte("target"), 0600); err != nil {
		t.Fatalf("write symlink target: %v", err)
	}
	symPath := filepath.Join(dir, "sym_identity.key")
	if err := os.Symlink(symTarget, symPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, _, _, err := p2p.LoadOrSaveP2PIdentity(symPath, false); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("expected symlink load to fail, got %v", err)
	}
	if _, _, _, err := p2p.LoadOrSaveP2PIdentity(symPath, true); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("expected symlink reset to fail, got %v", err)
	}
}
