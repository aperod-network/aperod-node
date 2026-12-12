package p2p

import (
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

type allowedPeersTestHandler struct{}

func (*allowedPeersTestHandler) OnBlock(*core.Block)                       {}
func (*allowedPeersTestHandler) OnTransaction(*core.Transaction)           {}
func (*allowedPeersTestHandler) OnVote(VoteMsg)                            {}
func (*allowedPeersTestHandler) CurrentHeight() uint64                     { return 0 }
func (*allowedPeersTestHandler) CurrentTailHashes(int) []crypto.Hash32     { return nil }
func (*allowedPeersTestHandler) GetBlock(crypto.Hash32) *core.Block        { return nil }

func TestHost_DynamicAllowedPeers_AddRemovePersistAndPinProtection(t *testing.T) {
	pinnedFP := strings.Repeat("a", 64)
	validatorFP := strings.Repeat("b", 64)
	sidecar := filepath.Join(t.TempDir(), "allowed_peers.json")

	h := NewHost(Config{
		ListenAddr:       "127.0.0.1:0",
		AllowedPeers:     []string{pinnedFP},
		AllowedPeersFile: sidecar,
	}, nil, nil)
	if err := h.initAllowedPeers(); err != nil {
		t.Fatalf("initAllowedPeers: %v", err)
	}

	// Static pin is allowed and cannot be removed.
	if !h.isPeerFingerprintAllowed(pinnedFP) {
		t.Fatal("expected static pinned fingerprint to be allowed")
	}
	if _, err := h.RemoveAllowedPeer(pinnedFP); !errors.Is(err, ErrPinnedAllowedPeer) {
		t.Fatalf("expected ErrPinnedAllowedPeer, got %v", err)
	}

	// Invalid fingerprint rejected.
	if err := h.AddAllowedPeer("not-a-hex-digest"); err == nil {
		t.Fatal("expected error for invalid fingerprint")
	}

	// Add dynamic validator fingerprint and verify persistence across restart.
	if err := h.AddAllowedPeer(validatorFP); err != nil {
		t.Fatalf("AddAllowedPeer: %v", err)
	}
	if !h.isPeerFingerprintAllowed(validatorFP) {
		t.Fatal("expected dynamic validator fingerprint to be allowed")
	}

	restarted := NewHost(Config{
		ListenAddr:       "127.0.0.1:0",
		AllowedPeers:     []string{pinnedFP},
		AllowedPeersFile: sidecar,
	}, nil, nil)
	if err := restarted.initAllowedPeers(); err != nil {
		t.Fatalf("restarted initAllowedPeers: %v", err)
	}
	if !restarted.isPeerFingerprintAllowed(validatorFP) {
		t.Fatal("expected persisted dynamic fingerprint to survive restart")
	}

	// Remove dynamic validator fingerprint and verify removal persists.
	removed, err := restarted.RemoveAllowedPeer(validatorFP)
	if err != nil || !removed {
		t.Fatalf("RemoveAllowedPeer: removed=%v err=%v", removed, err)
	}
	if restarted.isPeerFingerprintAllowed(validatorFP) {
		t.Fatal("expected removed fingerprint to be rejected")
	}
	removedAgain, err := restarted.RemoveAllowedPeer(validatorFP)
	if err != nil || removedAgain {
		t.Fatalf("expected second remove to return (false, nil), got (%v, %v)", removedAgain, err)
	}
}

func TestHost_DynamicAllowedPeers_LiveTLSAdmissionAndDisconnect(t *testing.T) {
	tlsA, fpA, err := GenerateNodeTLSConfig()
	if err != nil {
		t.Fatalf("GenerateNodeTLSConfig A: %v", err)
	}
	tlsB, fpB, err := GenerateNodeTLSConfig()
	if err != nil {
		t.Fatalf("GenerateNodeTLSConfig B: %v", err)
	}
	staticPin := strings.Repeat("c", 64)

	hostA := NewHost(Config{
		ListenAddr:       "127.0.0.1:0",
		MaxPeers:         5,
		NodeID:           "node-a",
		UserAgent:        "aperod/test",
		TLSConfig:        tlsA,
		SelfFingerprint:  fpA,
		AllowedPeers:     []string{staticPin},
		AllowedPeersFile: filepath.Join(t.TempDir(), "allowed_peers.json"),
		HandshakeTimeout: 3 * time.Second,
	}, &allowedPeersTestHandler{}, slog.Default())
	if err := hostA.Start(); err != nil {
		t.Fatalf("hostA.Start: %v", err)
	}
	defer hostA.Stop()

	hostB := NewHost(Config{
		ListenAddr:       "127.0.0.1:0",
		MaxPeers:         5,
		NodeID:           "node-b",
		UserAgent:        "aperod/test",
		TLSConfig:        tlsB,
		SelfFingerprint:  fpB,
		AllowedPeers:     []string{fpA},
		PeerWhitelist:    []string{hostA.ListenAddr()},
		HandshakeTimeout: 3 * time.Second,
	}, &allowedPeersTestHandler{}, slog.Default())
	if err := hostB.Start(); err != nil {
		t.Fatalf("hostB.Start: %v", err)
	}
	defer hostB.Stop()

	// Dynamically admit B on A without restarting A.
	if err := hostA.AddAllowedPeer(fpB); err != nil {
		t.Fatalf("AddAllowedPeer(fpB): %v", err)
	}
	hostB.DialPeer(hostA.ListenAddr())

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && hostA.PeerCount() == 0 {
		time.Sleep(25 * time.Millisecond)
	}
	if hostA.PeerCount() == 0 {
		t.Fatal("expected hostA to accept dynamically admitted peer B")
	}

	// Revoke B on A: active session must be disconnected immediately.
	removed, err := hostA.RemoveAllowedPeer(fpB)
	if err != nil || !removed {
		t.Fatalf("RemoveAllowedPeer(fpB): removed=%v err=%v", removed, err)
	}
	if hostA.PeerCount() != 0 {
		t.Fatalf("expected active peer B to be disconnected immediately, PeerCount=%d", hostA.PeerCount())
	}
}
