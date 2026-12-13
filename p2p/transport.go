package p2p

// transport.go — TLS authenticated transport for the Aperod P2P layer.
//
// Each node generates an ephemeral Ed25519 identity on startup and wraps its
// TCP listener / outbound dials with TLS 1.3.  Mutual authentication is
// enforced: both sides present a self-signed certificate and record the remote
// peer's public-key fingerprint as its authenticated identity.
//
// There is no certificate authority. Trust is established by requiring an
// explicit allow-list of SHA-256 SPKI fingerprints at the TLS handshake.
// This eliminates passive eavesdropping and active message injection from
// anyone who can reach port 30303.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// LoadOrSaveP2PIdentity loads the node's P2P TLS identity from keyPath.
// On first start (or when resetIdentity is true) a fresh Ed25519 key is
// generated and written to disk with mode 0600.  Subsequent starts load the
// persisted key so the node's TLS fingerprint remains stable across restarts,
// preventing certificate errors on peer allow-lists.
//
// keyPath is the full path to the key file (e.g. "<data_dir>/p2p_identity.key").
// The boolean return value isNew is true when a key was generated during this
// call; false means an existing key was loaded from disk.
//
// The key file contains the raw 64-byte Ed25519 private key (seed || public).
func LoadOrSaveP2PIdentity(keyPath string, resetIdentity bool) (*tls.Config, string, bool, error) {
	if !resetIdentity {
		info, err := os.Lstat(keyPath)
		if err == nil {
			if err := validateP2PIdentityFile(keyPath, info); err != nil {
				return nil, "", false, err
			}
			// #nosec G304 -- Local transport identity path from node startup; peers cannot select filesystem paths.
			data, err := os.ReadFile(keyPath)
			if err != nil {
				return nil, "", false, fmt.Errorf("p2p/transport: read identity key %s: %w", keyPath, err)
			}
			if len(data) == ed25519.PrivateKeySize {
				priv := ed25519.PrivateKey(data)
				pub := priv.Public().(ed25519.PublicKey)
				cfg, fp, err := nodeConfigFromKey(priv, pub)
				return cfg, fp, false, err
			}
			// File exists but is corrupt — fall through and regenerate.
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, "", false, fmt.Errorf("p2p/transport: inspect identity key %s: %w", keyPath, err)
		}
	} else if info, err := os.Lstat(keyPath); err == nil {
		if err := validateP2PIdentityFile(keyPath, info); err != nil {
			return nil, "", false, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, "", false, fmt.Errorf("p2p/transport: inspect identity key %s: %w", keyPath, err)
	}

	if info, err := os.Lstat(keyPath); err == nil && !info.Mode().IsRegular() {
		return nil, "", false, fmt.Errorf("p2p/transport: identity key path %s is not a regular file", keyPath)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, "", false, fmt.Errorf("p2p/transport: inspect identity key path %s: %w", keyPath, err)
	}

	// Generate a new identity key.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", false, fmt.Errorf("p2p/transport: generate ed25519 identity key: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0700); err != nil {
		return nil, "", false, fmt.Errorf("p2p/transport: create identity key dir: %w", err)
	}
	if err := writeP2PIdentityAtomic(keyPath, []byte(priv)); err != nil {
		return nil, "", false, fmt.Errorf("p2p/transport: save identity key to %s: %w", keyPath, err)
	}
	cfg, fp, err := nodeConfigFromKey(priv, pub)
	return cfg, fp, true, err
}

// writeP2PIdentityAtomic writes the raw Ed25519 identity key via a mode-0600
// sibling temporary file, fsyncs it, and atomically renames it into place.
// Using os.Rename avoids partial keys on crash and never follows a symlink at
// keyPath (replaces only after Lstat verification above).
func writeP2PIdentityAtomic(keyPath string, data []byte) error {
	dir := filepath.Dir(keyPath)
	tmp, err := os.CreateTemp(dir, ".p2p_identity.*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if info, err := os.Lstat(keyPath); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("identity key path %s is not a regular file", keyPath)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(tmpName, keyPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func validateP2PIdentityFile(path string, info os.FileInfo) error {
	if !info.Mode().IsRegular() {
		return fmt.Errorf("p2p/transport: identity key %s must be a regular file", path)
	}
	if info.Mode().Perm() != 0600 {
		return fmt.Errorf("p2p/transport: identity key %s must have mode 0600 (found %04o)", path, info.Mode().Perm())
	}
	if err := validateP2PIdentityOwner(info); err != nil {
		return fmt.Errorf("p2p/transport: identity key %s: %w", path, err)
	}
	return nil
}

// GenerateNodeTLSConfig creates an ephemeral Ed25519 identity and returns a
// *tls.Config together with the node's authenticated fingerprint (hex-encoded
// SHA-256 of the SPKI public key).
//
// The config is suitable for both the server side (tls.NewListener) and the
// client side (tls.DialWithDialer):
//
//   - Server: ClientAuth=RequireAnyClientCert — every client must present a
//     certificate; the chain is NOT verified (self-signed peers are fine).
//   - Client: InsecureSkipVerify=true — chain verification is skipped; callers
//     use PeerFingerprint to authenticate the remote identity.
//   - MinVersion: TLS 1.3 — older protocols are forbidden.
func GenerateNodeTLSConfig() (*tls.Config, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", fmt.Errorf("p2p/transport: generate ed25519 key: %w", err)
	}
	return nodeConfigFromKey(priv, pub)
}

// NodeTLSConfigFromKey builds a *tls.Config from an existing Ed25519 key pair.
// The fingerprint is the hex-encoded SHA-256 of the SubjectPublicKeyInfo.
func NodeTLSConfigFromKey(priv ed25519.PrivateKey, pub ed25519.PublicKey) (*tls.Config, string, error) {
	return nodeConfigFromKey(priv, pub)
}

// TLSConfigWithAllowedPeerFingerprints returns a cloned TLS config that
// authenticates the remote certificate against an explicit SPKI pin set.
// An empty or malformed list is rejected; there is no open-network fallback.
func TLSConfigWithAllowedPeerFingerprints(base *tls.Config, allowedPeers []string) (*tls.Config, error) {
	if base == nil {
		return nil, fmt.Errorf("p2p TLS config is required")
	}
	pinned, err := parseAllowedPeerFingerprints(allowedPeers)
	if err != nil {
		return nil, err
	}

	cfg := base.Clone()
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return fmt.Errorf("p2p TLS peer did not present a certificate")
		}
		fingerprint, err := spkiFingerprint(state.PeerCertificates[0].PublicKey)
		if err != nil {
			return fmt.Errorf("p2p TLS peer fingerprint: %w", err)
		}
		if _, ok := pinned[fingerprint]; !ok {
			return fmt.Errorf("p2p TLS peer fingerprint is not in allowed_peers")
		}
		return nil
	}
	return cfg, nil
}

// TLSConfigWithDynamicAllowedPeerFingerprints returns a cloned TLS config that
// authenticates each peer certificate against a live allow-list predicate.
// Fail-closed: nil base or nil predicate is rejected.
func TLSConfigWithDynamicAllowedPeerFingerprints(base *tls.Config, isAllowed func(string) bool) (*tls.Config, error) {
	if base == nil {
		return nil, fmt.Errorf("p2p TLS config is required")
	}
	if isAllowed == nil {
		return nil, fmt.Errorf("p2p TLS allow-list predicate is required")
	}

	cfg := base.Clone()
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return fmt.Errorf("p2p TLS peer did not present a certificate")
		}
		fingerprint, err := spkiFingerprint(state.PeerCertificates[0].PublicKey)
		if err != nil {
			return fmt.Errorf("p2p TLS peer fingerprint: %w", err)
		}
		if !isAllowed(fingerprint) {
			return fmt.Errorf("p2p TLS peer fingerprint is not in allowed_peers")
		}
		return nil
	}
	return cfg, nil
}

// ValidateAllowedPeerFingerprints checks the mandatory TLS pins without
// opening sockets, generating a node key, or contacting any peer.
func ValidateAllowedPeerFingerprints(allowedPeers []string) error {
	_, err := parseAllowedPeerFingerprints(allowedPeers)
	return err
}

func parseAllowedPeerFingerprints(allowedPeers []string) (map[string]struct{}, error) {
	if len(allowedPeers) == 0 {
		return nil, fmt.Errorf("p2p TLS requires at least one allowed peer fingerprint")
	}
	pinned := make(map[string]struct{}, len(allowedPeers))
	for _, value := range allowedPeers {
		fingerprint := strings.ToLower(strings.TrimSpace(value))
		decoded, err := hex.DecodeString(fingerprint)
		if err != nil || len(decoded) != sha256.Size {
			return nil, fmt.Errorf("invalid allowed peer fingerprint")
		}
		pinned[fingerprint] = struct{}{}
	}
	return pinned, nil
}

func nodeConfigFromKey(priv ed25519.PrivateKey, pub ed25519.PublicKey) (*tls.Config, string, error) {
	cert, err := selfSignedCert(priv, pub)
	if err != nil {
		return nil, "", err
	}
	fingerprint, err := spkiFingerprint(pub)
	if err != nil {
		return nil, "", err
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		// Server side: require the client to present a certificate.
		// RequireAnyClientCert means the cert must be sent but the chain is
		// not verified — appropriate for self-signed peer certs.
		ClientAuth: tls.RequireAnyClientCert,
		// Self-signed certificates have no CA chain. The callback rejects all
		// peers until an explicit pin set is installed by the P2P host.
		InsecureSkipVerify: true, //nolint:gosec // intentional — fingerprint auth
		MinVersion:         tls.VersionTLS13,
		VerifyConnection: func(tls.ConnectionState) error {
			return fmt.Errorf("p2p TLS peer pins are not configured")
		},
	}
	return cfg, fingerprint, nil
}

// PeerFingerprint returns the authenticated public-key fingerprint of the
// remote side of conn after a completed TLS handshake.
//
// The fingerprint is the hex-encoded SHA-256 of the peer's DER-encoded
// SubjectPublicKeyInfo (SPKI) — the same format used by node.yaml
// `allowed_peers` lists and the admin panel.
//
// Returns "" when conn is a plain net.Conn (no TLS — used in unit tests).
func PeerFingerprint(conn net.Conn) string {
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return ""
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return ""
	}
	fp, err := spkiFingerprint(state.PeerCertificates[0].PublicKey)
	if err != nil {
		return ""
	}
	return fp
}

// spkiFingerprint computes SHA-256(MarshalPKIXPublicKey(pub)) as a hex string.
func spkiFingerprint(pub interface{}) (string, error) {
	rawPub, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("p2p/transport: marshal public key: %w", err)
	}
	h := sha256.Sum256(rawPub)
	return hex.EncodeToString(h[:]), nil
}

// selfSignedCert creates a self-signed X.509 certificate for the given
// Ed25519 key pair.  The certificate is valid for 10 years from now.
func selfSignedCert(priv ed25519.PrivateKey, pub ed25519.PublicKey) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("p2p/transport: serial number: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "aperod-node"},
		NotBefore:    time.Now().Add(-time.Minute), // small back-date for clock skew
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("p2p/transport: create certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(certDER)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("p2p/transport: parse certificate: %w", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  priv,
		Leaf:        leaf,
	}, nil
}
