package node

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
