package node

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aperod/aperod/config"
)

func TestWitnessLibraryRejectsMainnetOverrideBeforeStorage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "must-not-be-created")
	_, err := New(&Config{Network: "mainnet", DataDir: path, WitnessActivationHeight: 100},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil || !strings.Contains(err.Error(), "mainnet witness_activation_height") {
		t.Fatalf("library path accepted unilateral Mainnet fork: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("invalid schedule touched storage: %v", err)
	}
}

func TestWitnessLibraryAcceptsOmittedAndExactMainnetSchedule(t *testing.T) {
	for _, requested := range []uint64{0, config.MainnetWitnessActivationHeight} {
		// Stop before opening a database: a regular file cannot be a data directory.
		path := filepath.Join(t.TempDir(), "not-a-directory")
		if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := New(&Config{Network: "mainnet", DataDir: path, WitnessActivationHeight: requested},
			slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err == nil || !strings.Contains(err.Error(), "create data dir") {
			t.Fatalf("valid schedule %d rejected before storage boundary: %v", requested, err)
		}
	}
}
