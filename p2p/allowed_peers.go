package p2p

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ErrPinnedAllowedPeer is returned when a caller tries to remove a static
// allowed_peers fingerprint that was pinned in node.yaml at startup.
var ErrPinnedAllowedPeer = errors.New("cannot remove static pinned allowed_peer from node.yaml")

func normalizePeerFingerprint(fp string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(fp))
	decoded, err := hex.DecodeString(norm)
	if err != nil || len(decoded) != sha256.Size {
		return "", fmt.Errorf("invalid allowed peer fingerprint")
	}
	return norm, nil
}

// initAllowedPeers validates static node.yaml pins and loads any persisted
// dynamic validator fingerprints from cfg.AllowedPeersFile.
func (h *Host) initAllowedPeers() error {
	pinned := make(map[string]struct{}, len(h.cfg.AllowedPeers))
	if h.cfg.TLSConfig != nil || len(h.cfg.AllowedPeers) > 0 {
		parsed, err := parseAllowedPeerFingerprints(h.cfg.AllowedPeers)
		if err != nil {
			return err
		}
		pinned = parsed
	}

	effective := make(map[string]struct{}, len(pinned))
	for fp := range pinned {
		effective[fp] = struct{}{}
	}

	if h.cfg.AllowedPeersFile != "" && h.cfg.AllowedPeersFile != "-" {
		// #nosec G304 -- Operator-configured sidecar file inside the node's own data_dir.
		data, err := os.ReadFile(h.cfg.AllowedPeersFile)
		if err == nil {
			var persisted []string
			if jsonErr := json.Unmarshal(data, &persisted); jsonErr != nil {
				return fmt.Errorf("p2p: corrupt allowed_peers file %q: %w", h.cfg.AllowedPeersFile, jsonErr)
			}
			for _, raw := range persisted {
				norm, normErr := normalizePeerFingerprint(raw)
				if normErr != nil {
					return fmt.Errorf("p2p: invalid fingerprint in %q: %w", h.cfg.AllowedPeersFile, normErr)
				}
				effective[norm] = struct{}{}
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("p2p: read allowed_peers file %q: %w", h.cfg.AllowedPeersFile, err)
		}
	}

	h.allowedPeersMu.Lock()
	h.pinnedAllowedPeers = pinned
	h.allowedPeers = effective
	h.allowedPeersMu.Unlock()
	return nil
}

func (h *Host) isPeerFingerprintAllowed(fp string) bool {
	norm := strings.ToLower(strings.TrimSpace(fp))
	h.allowedPeersMu.RLock()
	defer h.allowedPeersMu.RUnlock()
	if len(h.allowedPeers) == 0 {
		// Fallback for unit tests that construct a Host without calling Start().
		for _, a := range h.cfg.AllowedPeers {
			if strings.EqualFold(strings.TrimSpace(a), norm) {
				return true
			}
		}
		return false
	}
	_, ok := h.allowedPeers[norm]
	return ok
}

// GetAllowedPeers returns a sorted copy of all currently allowed P2P TLS fingerprints
// (static node.yaml pins plus dynamically admitted validators).
func (h *Host) GetAllowedPeers() []string {
	h.allowedPeersMu.RLock()
	defer h.allowedPeersMu.RUnlock()
	out := make([]string, 0, len(h.allowedPeers))
	for fp := range h.allowedPeers {
		out = append(out, fp)
	}
	sort.Strings(out)
	return out
}

// AddAllowedPeer validates and adds a 64-hex SHA-256 SPKI fingerprint to the
// live P2P allow-list and persists the dynamic set to cfg.AllowedPeersFile.
func (h *Host) AddAllowedPeer(fp string) error {
	norm, err := normalizePeerFingerprint(fp)
	if err != nil {
		return err
	}
	h.allowedPeersMu.Lock()
	if h.allowedPeers == nil {
		h.allowedPeers = make(map[string]struct{})
	}
	if _, exists := h.allowedPeers[norm]; exists {
		h.allowedPeersMu.Unlock()
		return nil
	}
	h.allowedPeers[norm] = struct{}{}
	dynamic := h.dynamicAllowedPeersLocked()
	h.allowedPeersMu.Unlock()

	if err := h.saveAllowedPeersToFile(dynamic); err != nil {
		h.allowedPeersMu.Lock()
		delete(h.allowedPeers, norm)
		h.allowedPeersMu.Unlock()
		return err
	}
	if h.log != nil {
		h.log.Info("p2p: allowed peer fingerprint added", "fingerprint", norm)
	}
	return nil
}

// RemoveAllowedPeer removes a dynamically admitted fingerprint from the live
// allow-list, persists the change, and immediately disconnects any active peers
// using that fingerprint. Static pins from node.yaml cannot be removed.
func (h *Host) RemoveAllowedPeer(fp string) (bool, error) {
	norm, err := normalizePeerFingerprint(fp)
	if err != nil {
		return false, err
	}
	h.allowedPeersMu.Lock()
	if _, isPinned := h.pinnedAllowedPeers[norm]; isPinned {
		h.allowedPeersMu.Unlock()
		return false, ErrPinnedAllowedPeer
	}
	if _, exists := h.allowedPeers[norm]; !exists {
		h.allowedPeersMu.Unlock()
		return false, nil
	}
	delete(h.allowedPeers, norm)
	dynamic := h.dynamicAllowedPeersLocked()
	h.allowedPeersMu.Unlock()

	if err := h.saveAllowedPeersToFile(dynamic); err != nil {
		h.allowedPeersMu.Lock()
		h.allowedPeers[norm] = struct{}{}
		h.allowedPeersMu.Unlock()
		return false, err
	}

	// Immediately disconnect any active peer sessions authenticated with this fingerprint.
	disconnected := 0
	h.mu.Lock()
	for addr, p := range h.peers {
		if strings.EqualFold(p.tlsFingerprint, norm) {
			h.closeTransport(p.conn, "removeAllowedPeer")
			delete(h.peers, addr)
			disconnected++
		}
	}
	h.mu.Unlock()

	if h.log != nil {
		h.log.Info("p2p: allowed peer fingerprint removed",
			"fingerprint", norm, "disconnected_sessions", disconnected)
	}
	return true, nil
}

func (h *Host) dynamicAllowedPeersLocked() []string {
	out := make([]string, 0, len(h.allowedPeers))
	for fp := range h.allowedPeers {
		if _, isPinned := h.pinnedAllowedPeers[fp]; !isPinned {
			out = append(out, fp)
		}
	}
	sort.Strings(out)
	return out
}

func (h *Host) saveAllowedPeersToFile(entries []string) error {
	if h.cfg.AllowedPeersFile == "" || h.cfg.AllowedPeersFile == "-" {
		return nil
	}
	if entries == nil {
		entries = []string{}
	}
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(h.cfg.AllowedPeersFile)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".allowed_peers-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, h.cfg.AllowedPeersFile); err != nil {
		return fmt.Errorf("rename %q -> %q: %w", tmpName, h.cfg.AllowedPeersFile, errors.Join(err, os.Remove(tmpName)))
	}
	return nil
}
