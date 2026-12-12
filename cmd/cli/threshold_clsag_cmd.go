package main

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"filippo.io/edwards25519"
	"github.com/spf13/cobra"

	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/wallet"
)

// ─── JSON wire types for distributed threshold CLSAG CLI ──────────────────────

type cliDKGStateFile struct {
	Version     int      `json:"version"`
	Index       int      `json:"index"`
	Threshold   int      `json:"threshold"`
	Total       int      `json:"total"`
	Coeffs      []string `json:"coeffs"`
	Commitments []string `json:"commitments"`
}

type cliDKGCommitmentFile struct {
	Index       int      `json:"index"`
	Commitments []string `json:"commitments"`
}

type cliDKGPrivateShareFile struct {
	FromIndex int    `json:"from_index"`
	ToIndex   int    `json:"to_index"`
	Value     string `json:"value"`
}

type cliThresholdShareFile struct {
	Version         int      `json:"version"`
	Index           int      `json:"index"`
	Threshold       int      `json:"threshold"`
	Total           int      `json:"total"`
	SecretShare     string   `json:"secret_share"`
	GroupSpendPub   string   `json:"group_spend_pub"`
	ParticipantPubs []string `json:"participant_pubs"`
	SharedViewPriv  string   `json:"shared_view_priv"`
	SharedViewPub   string   `json:"shared_view_pub"`
	Network         byte     `json:"network"`
	Address         string   `json:"address"`
}

type cliThresholdSessionFile struct {
	SessionID       string   `json:"session_id"`
	SignerIndices   []int    `json:"signer_indices"`
	Message         string   `json:"message"`
	RingKeys        []string `json:"ring_keys"`
	RingCommitments []string `json:"ring_commitments"`
	PseudoOut       string   `json:"pseudo_out"`
	RealIdx         int      `json:"real_idx"`
	HsScalar        string   `json:"hs_scalar"`
	InputBlind      string   `json:"input_blind"`
	PseudoBlind     string   `json:"pseudo_blind"`
}

type cliPartialKeyImageFile struct {
	Index            int    `json:"index"`
	PartialKI        string `json:"partial_ki"`
	DLEQCommitmentG  string `json:"dleq_commitment_g"`
	DLEQCommitmentHp string `json:"dleq_commitment_hp"`
	DLEQResponse     string `json:"dleq_response"`
}

type cliRound1CommitmentFile struct {
	Index int    `json:"index"`
	DL    string `json:"dl"`
	DR    string `json:"dr"`
	EL    string `json:"el"`
	ER    string `json:"er"`
}

type cliPendingNonceFile struct {
	Version       int    `json:"version"`
	SessionID     string `json:"session_id"`
	Index         int    `json:"index"`
	D             string `json:"d"`
	E             string `json:"e"`
	BindingDigest string `json:"binding_digest"`
}

type cliDecoysFile struct {
	RealIdx   int      `json:"real_idx"`
	Responses []string `json:"responses"`
}

type cliRound2ShareFile struct {
	Index    int    `json:"index"`
	Response string `json:"response"`
}

const (
	cliThresholdSecretFormat = "aperod.threshold-secret.v1"
	maxThresholdSecretBytes  = 1 << 20
)

type cliThresholdSecretEnvelope struct {
	Format   string             `json:"format"`
	Keystore *wallet.KeystoreV1 `json:"keystore"`
}

type cliThresholdSecretPayload struct {
	Version int             `json:"version"`
	Kind    string          `json:"kind"`
	Payload json.RawMessage `json:"payload"`
}

type cliCLSAGSignatureFile struct {
	C1       string   `json:"c1"`
	S        []string `json:"s"`
	KeyImage string   `json:"key_image"`
	D        string   `json:"d"`
}

// thresholdPasswordPrompt is replaceable in tests; production reads without
// echoing from the terminal.
var thresholdPasswordPrompt = readPassword

// thresholdNonceAfterMarkerSync is a test fault-injection hook. Production
// leaves it nil; tests use it to simulate an abrupt process exit at the
// durable-consumed-marker boundary.
var thresholdNonceAfterMarkerSync func()

// thresholdRound1AfterNoncePersist is a test fault-injection hook. Production
// leaves it nil; tests use it to simulate a process exit before the commitment
// file is written.
var thresholdRound1AfterNoncePersist func()

// thresholdRound1BeforeNonceCreate is a test barrier for concurrent Round 1
// subprocesses. Production leaves it nil.
var thresholdRound1BeforeNonceCreate func()

// thresholdRound1AfterNonceCreate is a test barrier for recovery attempts
// while the nonce file exists but has not yet received its contents.
var thresholdRound1AfterNonceCreate func()

// ─── Hex & file helpers ───────────────────────────────────────────────────────

func decodeHex32(s, field string) ([32]byte, error) {
	var out [32]byte
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return out, fmt.Errorf("decode %s: %w", field, err)
	}
	if len(raw) != 32 {
		return out, fmt.Errorf("%s must be 32 bytes, got %d", field, len(raw))
	}
	copy(out[:], raw)
	return out, nil
}

func writeJSONFile(path string, v any, perm os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, perm)
}

func promptThresholdPassword(confirm bool) (string, error) {
	password, err := thresholdPasswordPrompt("Threshold secret password: ")
	if err != nil {
		return "", fmt.Errorf("read threshold password: %w", err)
	}
	if password == "" {
		return "", fmt.Errorf("threshold password cannot be empty")
	}
	if !confirm {
		return password, nil
	}
	repeated, err := thresholdPasswordPrompt("Confirm threshold password: ")
	if err != nil {
		return "", fmt.Errorf("confirm threshold password: %w", err)
	}
	if !hmac.Equal([]byte(password), []byte(repeated)) {
		return "", fmt.Errorf("threshold passwords do not match")
	}
	return password, nil
}

func encodeThresholdSecret(kind string, value any, password string) ([]byte, error) {
	if strings.TrimSpace(kind) == "" || password == "" {
		return nil, fmt.Errorf("threshold secret kind and password are required")
	}
	payloadJSON, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("encode threshold secret: %w", err)
	}
	payload := cliThresholdSecretPayload{Version: 1, Kind: kind, Payload: payloadJSON}
	plaintext, err := json.Marshal(payload)
	clear(payloadJSON)
	if err != nil {
		return nil, fmt.Errorf("encode threshold secret payload: %w", err)
	}
	defer clear(plaintext)

	// KeystoreV1 supplies the established PBKDF2-SHA256 and AES-256-GCM format.
	// DecryptMnemonic enforces the maximum KDF iteration count before deriving.
	keystore, err := wallet.EncryptMnemonic(string(plaintext), password, "threshold-cli")
	if err != nil {
		return nil, fmt.Errorf("encrypt threshold secret: %w", err)
	}
	envelope := cliThresholdSecretEnvelope{Format: cliThresholdSecretFormat, Keystore: keystore}
	encoded, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode encrypted threshold secret: %w", err)
	}
	return append(encoded, '\n'), nil
}

func decodeThresholdSecret(data []byte, expectedKind, password string, dst any) error {
	if len(data) > maxThresholdSecretBytes {
		return fmt.Errorf("threshold secret file exceeds maximum size of %d bytes", maxThresholdSecretBytes)
	}
	var header struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		return err
	}
	if header.Format == "" {
		return json.Unmarshal(data, dst)
	}
	if header.Format != cliThresholdSecretFormat {
		return fmt.Errorf("unsupported threshold secret format %q", header.Format)
	}
	var envelope cliThresholdSecretEnvelope
	if err := json.Unmarshal(data, &envelope); err != nil {
		return fmt.Errorf("decode encrypted threshold secret: %w", err)
	}
	if envelope.Keystore == nil {
		return fmt.Errorf("encrypted threshold secret has no keystore")
	}
	plaintext, err := wallet.DecryptMnemonic(envelope.Keystore, password)
	if err != nil {
		return fmt.Errorf("decrypt threshold secret: %w", err)
	}
	raw := []byte(plaintext)
	defer clear(raw)
	var payload cliThresholdSecretPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return fmt.Errorf("decode threshold secret payload: %w", err)
	}
	if payload.Version != 1 || payload.Kind != expectedKind {
		return fmt.Errorf("threshold secret payload type does not match %q", expectedKind)
	}
	if len(payload.Payload) == 0 {
		return fmt.Errorf("threshold secret payload is empty")
	}
	if err := json.Unmarshal(payload.Payload, dst); err != nil {
		return fmt.Errorf("decode threshold secret data: %w", err)
	}
	return nil
}

func readThresholdFile(path string) ([]byte, error) {
	// #nosec G304 -- Operator-provided local secret-file path.
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(f, maxThresholdSecretBytes+1))
	closeErr := f.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close threshold secret file: %w", closeErr)
	}
	if len(data) > maxThresholdSecretBytes {
		clear(data)
		return nil, fmt.Errorf("threshold secret file exceeds maximum size of %d bytes", maxThresholdSecretBytes)
	}
	return data, nil
}

func readThresholdSecretJSON(path, kind string, dst any) error {
	data, err := readThresholdFile(path)
	if err != nil {
		return fmt.Errorf("read threshold secret %s: %w", path, err)
	}
	defer clear(data)
	var header struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		return fmt.Errorf("decode threshold secret %s: %w", path, err)
	}
	password := ""
	if header.Format != "" {
		if header.Format != cliThresholdSecretFormat {
			return fmt.Errorf("unsupported threshold secret format %q", header.Format)
		}
		password, err = promptThresholdPassword(false)
		if err != nil {
			return err
		}
	}
	err = decodeThresholdSecret(data, kind, password, dst)
	if err != nil {
		return fmt.Errorf("read threshold secret %s: %w", path, err)
	}
	return nil
}

func writeThresholdSecretFile(path, kind string, value any, password string) error {
	data, err := encodeThresholdSecret(kind, value, password)
	if err != nil {
		return err
	}
	defer clear(data)
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create secret directory: %w", err)
		}
	}
	// O_EXCL prevents overwriting a different secret file and guarantees new
	// sensitive files receive owner-only permissions.
	// #nosec G304 -- Operator-provided local secret-file path.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		overwriteAndRemove(path)
		return fmt.Errorf("write encrypted threshold secret: %w", err)
	}
	if err := f.Close(); err != nil {
		overwriteAndRemove(path)
		return fmt.Errorf("close encrypted threshold secret: %w", err)
	}
	return nil
}

func replaceThresholdSecretFile(path, kind string, value any, password string) (resultErr error) {
	data, err := encodeThresholdSecret(kind, value, password)
	if err != nil {
		return err
	}
	defer clear(data)
	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create secret directory: %w", err)
	}
	temp, err := os.CreateTemp(dir, ".threshold-secret-*")
	if err != nil {
		return fmt.Errorf("create temporary encrypted session: %w", err)
	}
	tempPath := temp.Name()
	defer func() {
		if err := os.Remove(tempPath); err != nil && !os.IsNotExist(err) && resultErr == nil {
			resultErr = fmt.Errorf("remove temporary encrypted session: %w", err)
		}
	}()
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return fmt.Errorf("set encrypted session permissions: %w", err)
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return fmt.Errorf("write encrypted session: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("sync encrypted session: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close encrypted session: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("replace session with encrypted file: %w", err)
	}
	return nil
}

func sameThresholdFilePath(left, right string) bool {
	leftAbs, leftErr := filepath.Abs(left)
	rightAbs, rightErr := filepath.Abs(right)
	return leftErr == nil && rightErr == nil && filepath.Clean(leftAbs) == filepath.Clean(rightAbs)
}

func readJSONFile(path string, dst any) error {
	// #nosec G304 -- CLI operator explicitly selects local protocol file paths.
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, dst)
}

func splitCSVPaths(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func loadThresholdShare(path string) (wallet.ThresholdParticipantShare, error) {
	var f cliThresholdShareFile
	if err := readThresholdSecretJSON(path, "participant-share", &f); err != nil {
		return wallet.ThresholdParticipantShare{}, fmt.Errorf("read share %s: %w", path, err)
	}
	defer func() {
		f.SecretShare = ""
		f.SharedViewPriv = ""
	}()
	secret, err := decodeHex32(f.SecretShare, "secret_share")
	if err != nil {
		return wallet.ThresholdParticipantShare{}, err
	}
	groupPub, err := decodeHex32(f.GroupSpendPub, "group_spend_pub")
	if err != nil {
		return wallet.ThresholdParticipantShare{}, err
	}
	viewPriv, err := decodeHex32(f.SharedViewPriv, "shared_view_priv")
	if err != nil {
		return wallet.ThresholdParticipantShare{}, err
	}
	viewPub, err := decodeHex32(f.SharedViewPub, "shared_view_pub")
	if err != nil {
		return wallet.ThresholdParticipantShare{}, err
	}
	partPubs := make([]crypto.Point32, len(f.ParticipantPubs))
	for i, ps := range f.ParticipantPubs {
		pt, err := decodeHex32(ps, fmt.Sprintf("participant_pubs[%d]", i))
		if err != nil {
			return wallet.ThresholdParticipantShare{}, err
		}
		partPubs[i] = pt
	}
	return wallet.ThresholdParticipantShare{
		Index:           f.Index,
		Threshold:       f.Threshold,
		Total:           f.Total,
		SecretShare:     secret,
		GroupSpendPub:   groupPub,
		ParticipantPubs: partPubs,
		SharedViewPriv:  viewPriv,
		SharedViewPub:   viewPub,
		Network:         crypto.NetworkByte(f.Network),
		Address:         crypto.Address(f.Address),
	}, nil
}

func clearThresholdParticipantShare(share *wallet.ThresholdParticipantShare) {
	if share == nil {
		return
	}
	clear(share.SecretShare[:])
	clear(share.SharedViewPriv[:])
}

func loadThresholdSession(path string) (wallet.ThresholdCLSAGSession, error) {
	var f cliThresholdSessionFile
	if err := readThresholdSecretJSON(path, "signing-session", &f); err != nil {
		return wallet.ThresholdCLSAGSession{}, fmt.Errorf("read session %s: %w", path, err)
	}
	defer clearThresholdSessionFile(&f)
	sid, err := decodeHex32(f.SessionID, "session_id")
	if err != nil {
		return wallet.ThresholdCLSAGSession{}, err
	}
	var msg crypto.Hash32
	if strings.TrimSpace(f.Message) != "" {
		msg, err = decodeHex32(f.Message, "message")
		if err != nil {
			return wallet.ThresholdCLSAGSession{}, err
		}
	}
	pseudoOut, err := decodeHex32(f.PseudoOut, "pseudo_out")
	if err != nil {
		return wallet.ThresholdCLSAGSession{}, err
	}
	hs, err := decodeHex32(f.HsScalar, "hs_scalar")
	defer clear(hs[:])
	if err != nil {
		return wallet.ThresholdCLSAGSession{}, err
	}
	inBlind, err := decodeHex32(f.InputBlind, "input_blind")
	defer clear(inBlind[:])
	if err != nil {
		return wallet.ThresholdCLSAGSession{}, err
	}
	psBlind, err := decodeHex32(f.PseudoBlind, "pseudo_blind")
	defer clear(psBlind[:])
	if err != nil {
		return wallet.ThresholdCLSAGSession{}, err
	}
	ringKeys := make([]crypto.Point32, len(f.RingKeys))
	for i, ks := range f.RingKeys {
		pt, err := decodeHex32(ks, fmt.Sprintf("ring_keys[%d]", i))
		if err != nil {
			return wallet.ThresholdCLSAGSession{}, err
		}
		ringKeys[i] = pt
	}
	ringCommits := make([]crypto.Commitment, len(f.RingCommitments))
	for i, cs := range f.RingCommitments {
		c, err := decodeHex32(cs, fmt.Sprintf("ring_commitments[%d]", i))
		if err != nil {
			return wallet.ThresholdCLSAGSession{}, err
		}
		ringCommits[i] = c
	}
	return wallet.ThresholdCLSAGSession{
		SessionID:       sid,
		SignerIndices:   f.SignerIndices,
		Message:         msg,
		RingKeys:        ringKeys,
		RingCommitments: ringCommits,
		PseudoOut:       pseudoOut,
		RealIdx:         f.RealIdx,
		HsScalar:        hs,
		InputBlind:      inBlind,
		PseudoBlind:     psBlind,
	}, nil
}

func clearThresholdSessionFile(file *cliThresholdSessionFile) {
	if file == nil {
		return
	}
	file.HsScalar = ""
	file.InputBlind = ""
	file.PseudoBlind = ""
}

func clearThresholdSession(session *wallet.ThresholdCLSAGSession) {
	if session == nil {
		return
	}
	clear(session.HsScalar[:])
	clear(session.InputBlind[:])
	clear(session.PseudoBlind[:])
}

func thresholdSessionFileFromWallet(session wallet.ThresholdCLSAGSession) cliThresholdSessionFile {
	file := cliThresholdSessionFile{
		SessionID:       hex.EncodeToString(session.SessionID[:]),
		SignerIndices:   append([]int(nil), session.SignerIndices...),
		RingKeys:        make([]string, len(session.RingKeys)),
		RingCommitments: make([]string, len(session.RingCommitments)),
		PseudoOut:       hex.EncodeToString(session.PseudoOut[:]),
		RealIdx:         session.RealIdx,
		HsScalar:        hex.EncodeToString(session.HsScalar[:]),
		InputBlind:      hex.EncodeToString(session.InputBlind[:]),
		PseudoBlind:     hex.EncodeToString(session.PseudoBlind[:]),
	}
	if session.Message != (crypto.Hash32{}) {
		file.Message = hex.EncodeToString(session.Message[:])
	}
	for i, key := range session.RingKeys {
		file.RingKeys[i] = hex.EncodeToString(key[:])
	}
	for i, commitment := range session.RingCommitments {
		file.RingCommitments[i] = hex.EncodeToString(commitment[:])
	}
	return file
}

func loadPartialKeyImages(csvPaths string) ([]wallet.ThresholdPartialKeyImage, error) {
	paths := splitCSVPaths(csvPaths)
	out := make([]wallet.ThresholdPartialKeyImage, 0, len(paths))
	for _, p := range paths {
		var f cliPartialKeyImageFile
		if err := readJSONFile(p, &f); err != nil {
			return nil, fmt.Errorf("read partial KI %s: %w", p, err)
		}
		pki, err := decodeHex32(f.PartialKI, "partial_ki")
		if err != nil {
			return nil, err
		}
		cg, err := decodeHex32(f.DLEQCommitmentG, "dleq_commitment_g")
		if err != nil {
			return nil, err
		}
		chp, err := decodeHex32(f.DLEQCommitmentHp, "dleq_commitment_hp")
		if err != nil {
			return nil, err
		}
		resp, err := decodeHex32(f.DLEQResponse, "dleq_response")
		if err != nil {
			return nil, err
		}
		out = append(out, wallet.ThresholdPartialKeyImage{
			Index:     f.Index,
			PartialKI: pki,
			DLEQProof: crypto.KeyImageDLEQProof{
				CommitmentG:  cg,
				CommitmentHp: chp,
				Response:     resp,
			},
		})
	}
	return out, nil
}

func loadRound1Commitments(csvPaths string) ([]wallet.ThresholdRound1Commitment, error) {
	paths := splitCSVPaths(csvPaths)
	out := make([]wallet.ThresholdRound1Commitment, 0, len(paths))
	for _, p := range paths {
		var f cliRound1CommitmentFile
		if err := readJSONFile(p, &f); err != nil {
			return nil, fmt.Errorf("read round1 %s: %w", p, err)
		}
		dl, err := decodeHex32(f.DL, "dl")
		if err != nil {
			return nil, err
		}
		dr, err := decodeHex32(f.DR, "dr")
		if err != nil {
			return nil, err
		}
		el, err := decodeHex32(f.EL, "el")
		if err != nil {
			return nil, err
		}
		er, err := decodeHex32(f.ER, "er")
		if err != nil {
			return nil, err
		}
		out = append(out, wallet.ThresholdRound1Commitment{
			Index: f.Index,
			DL:    dl,
			DR:    dr,
			EL:    el,
			ER:    er,
		})
	}
	return out, nil
}

func loadDecoyResponses(path string) ([][32]byte, error) {
	var f cliDecoysFile
	if err := readJSONFile(path, &f); err != nil {
		return nil, fmt.Errorf("read decoys %s: %w", path, err)
	}
	out := make([][32]byte, len(f.Responses))
	for i, s := range f.Responses {
		if strings.TrimSpace(s) == "" {
			continue
		}
		b, err := decodeHex32(s, fmt.Sprintf("responses[%d]", i))
		if err != nil {
			return nil, err
		}
		out[i] = b
	}
	return out, nil
}

func loadRound2Shares(csvPaths string) ([]wallet.ThresholdRound2Share, error) {
	paths := splitCSVPaths(csvPaths)
	out := make([]wallet.ThresholdRound2Share, 0, len(paths))
	for _, p := range paths {
		var f cliRound2ShareFile
		if err := readJSONFile(p, &f); err != nil {
			return nil, fmt.Errorf("read round2 %s: %w", p, err)
		}
		resp, err := decodeHex32(f.Response, "response")
		if err != nil {
			return nil, err
		}
		out = append(out, wallet.ThresholdRound2Share{
			Index:    f.Index,
			Response: resp,
		})
	}
	return out, nil
}

func overwriteAndRemove(path string) {
	// #nosec G304 -- Operator-provided local state file being shredded after finalization.
	if info, err := os.Stat(path); err == nil && info.Size() > 0 {
		zeros := make([]byte, info.Size())
		_ = os.WriteFile(path, zeros, 0o600)
	}
	_ = os.Remove(path)
}

func syncThresholdFileDirectory(path string) error {
	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	// #nosec G304 -- Directory derives from operator-selected local nonce/output paths.
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open directory %s for sync: %w", dir, err)
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return fmt.Errorf("sync directory %s: %w", dir, err)
	}
	if err := d.Close(); err != nil {
		return fmt.Errorf("close directory %s after sync: %w", dir, err)
	}
	return nil
}

func writeRecoveredRound1Commitment(path string, commitment cliRound1CommitmentFile) error {
	data, err := json.MarshalIndent(commitment, "", "  ")
	if err != nil {
		return fmt.Errorf("encode recovered Round 1 commitment: %w", err)
	}
	data = append(data, '\n')
	// #nosec G302,G304 -- This is a public commitment at the operator-selected output path.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		if !os.IsExist(err) {
			return fmt.Errorf("create recovered Round 1 commitment: %w", err)
		}
		var existing cliRound1CommitmentFile
		if err := readJSONFile(path, &existing); err != nil {
			return fmt.Errorf("inspect existing Round 1 commitment: %w", err)
		}
		if existing != commitment {
			return fmt.Errorf("refusing to replace a different Round 1 commitment at %s", path)
		}
		// #nosec G304 -- The path is the operator-selected public commitment output.
		existingFile, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return fmt.Errorf("open recovered Round 1 commitment for sync: %w", err)
		}
		if err := existingFile.Sync(); err != nil {
			_ = existingFile.Close()
			return fmt.Errorf("sync existing Round 1 commitment: %w", err)
		}
		if err := existingFile.Close(); err != nil {
			return fmt.Errorf("close existing Round 1 commitment: %w", err)
		}
		return syncThresholdFileDirectory(path)
	}
	if n, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("write recovered Round 1 commitment: %w", err)
	} else if n != len(data) {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("write recovered Round 1 commitment: short write (%d bytes)", n)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync recovered Round 1 commitment: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close recovered Round 1 commitment: %w", err)
	}
	if err := syncThresholdFileDirectory(path); err != nil {
		return fmt.Errorf("persist recovered Round 1 commitment: %w", err)
	}
	return nil
}

func overwriteAndRemoveThresholdNonce(path string) error {
	// #nosec G304 -- Operator-selected local nonce-store path.
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("open pending nonce for removal: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("stat pending nonce before removal: %w", err)
	}
	zeros := make([]byte, 32*1024)
	defer clear(zeros)
	remaining := info.Size()
	for remaining > 0 {
		chunk := int64(len(zeros))
		if remaining < chunk {
			chunk = remaining
		}
		n, err := f.Write(zeros[:int(chunk)])
		if err != nil {
			_ = f.Close()
			return fmt.Errorf("overwrite pending nonce before removal: %w", err)
		}
		if n == 0 {
			_ = f.Close()
			return fmt.Errorf("overwrite pending nonce before removal: zero-byte write")
		}
		remaining -= int64(n)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync overwritten pending nonce: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close overwritten pending nonce: %w", err)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove pending nonce: %w", err)
	}
	if err := syncThresholdFileDirectory(path); err != nil {
		return fmt.Errorf("persist pending nonce removal: %w", err)
	}
	return nil
}

func consumeThresholdNonce(usedPath, noncePath string) error {
	// #nosec G304 -- Operator-provided local nonce store path.
	used, err := os.OpenFile(usedPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	n, err := used.WriteString("consumed\n")
	if err != nil {
		_ = used.Close()
		return fmt.Errorf("write consumed marker: %w", err)
	}
	if n != len("consumed\n") {
		_ = used.Close()
		return fmt.Errorf("write consumed marker: short write (%d bytes)", n)
	}
	if err := used.Sync(); err != nil {
		_ = used.Close()
		return fmt.Errorf("sync consumed marker: %w", err)
	}
	if err := used.Close(); err != nil {
		return fmt.Errorf("close consumed marker: %w", err)
	}
	// Persist both marker contents and the directory entry before deleting the
	// nonce. A crash before this point leaves the nonce available but unused.
	if err := syncThresholdFileDirectory(usedPath); err != nil {
		return fmt.Errorf("persist consumed marker: %w", err)
	}
	if thresholdNonceAfterMarkerSync != nil {
		thresholdNonceAfterMarkerSync()
	}
	if err := overwriteAndRemoveThresholdNonce(noncePath); err != nil {
		return err
	}
	return nil
}

func nonceFilePaths(nonceDir string, sessionID crypto.Hash32) (noncePath, usedPath string) {
	sidHex := hex.EncodeToString(sessionID[:])
	return filepath.Join(nonceDir, sidHex+".nonce.json"), filepath.Join(nonceDir, sidHex+".used")
}

func recoverThresholdRound1Commitment(
	share wallet.ThresholdParticipantShare,
	session wallet.ThresholdCLSAGSession,
	noncePath string,
	outPath string,
) error {
	nonceData, err := readThresholdFile(noncePath)
	if err != nil {
		return fmt.Errorf("read pending nonce for Round 1 recovery: %w", err)
	}
	defer clear(nonceData)
	var header struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(nonceData, &header); err != nil {
		return fmt.Errorf("read pending nonce format: %w", err)
	}
	if header.Format != "" && header.Format != cliThresholdSecretFormat {
		return fmt.Errorf("unsupported threshold nonce format %q", header.Format)
	}
	password := ""
	if header.Format == cliThresholdSecretFormat {
		password, err = promptThresholdPassword(false)
		if err != nil {
			return err
		}
		defer func() { password = "" }()
	}
	var nonceFile cliPendingNonceFile
	if err := decodeThresholdSecret(nonceData, "pending-nonce", password, &nonceFile); err != nil {
		return fmt.Errorf("decrypt pending nonce for Round 1 recovery: %w", err)
	}
	defer func() {
		nonceFile.D = ""
		nonceFile.E = ""
	}()
	if nonceFile.Version != 1 {
		return fmt.Errorf("unsupported pending nonce version %d", nonceFile.Version)
	}
	sessionID, err := decodeHex32(nonceFile.SessionID, "nonce.session_id")
	if err != nil {
		return err
	}
	dBytes, err := decodeHex32(nonceFile.D, "nonce.d")
	if err != nil {
		return err
	}
	defer clear(dBytes[:])
	eBytes, err := decodeHex32(nonceFile.E, "nonce.e")
	if err != nil {
		return err
	}
	defer clear(eBytes[:])
	bindingDigest, err := decodeHex32(nonceFile.BindingDigest, "nonce.binding_digest")
	if err != nil {
		return err
	}
	state := wallet.ThresholdPendingNonceState{
		SessionID:     sessionID,
		Index:         nonceFile.Index,
		D:             dBytes,
		E:             eBytes,
		BindingDigest: bindingDigest,
	}
	defer func() {
		clear(state.D[:])
		clear(state.E[:])
	}()
	signer := wallet.NewThresholdCLSAGSigner(share)
	defer signer.Destroy()
	commitment, err := signer.Round1CommitmentFromState(session, state)
	if err != nil {
		return fmt.Errorf("reconstruct Round 1 commitment: %w", err)
	}
	file := cliRound1CommitmentFile{
		Index: commitment.Index,
		DL:    hex.EncodeToString(commitment.DL[:]),
		DR:    hex.EncodeToString(commitment.DR[:]),
		EL:    hex.EncodeToString(commitment.EL[:]),
		ER:    hex.EncodeToString(commitment.ER[:]),
	}
	if err := writeRecoveredRound1Commitment(outPath, file); err != nil {
		return err
	}
	fmt.Printf("Recovered Round 1 commitment for signer %d -> %s\n", commitment.Index, outPath)
	return nil
}

// ─── Cobra commands: aperod wallet threshold ... ──────────────────────────────

var walletThresholdCmd = &cobra.Command{
	Use:   "threshold",
	Short: "Distributed t-of-n threshold CLSAG wallet (Feldman DKG + 2-round signing)",
	Long: `Create and sign with a distributed t-of-n threshold CLSAG wallet without
reconstructing the combined spend private key on any device.

DKG flow:
  1. Each participant runs: aperod wallet threshold dkg-init --encrypt
  2. Exchange public commitments and private peer shares
  3. Each participant runs: aperod wallet threshold dkg-finalize --encrypt

Encrypted DKG and participant-share files use the wallet KeystoreV1 format.
Recipients need the password used to encrypt each private DKG share; exchange
that password through a separate trusted channel. Legacy plaintext files remain
readable. Round 1 always encrypts its one-time nonce state and prompts for a
password; Round 2 consumes and deletes that state even if decryption fails.

2-round CLSAG signing flow:
  1. Each signer runs:  aperod wallet threshold partial-ki
  2. Coordinator runs:  aperod wallet threshold aggregate-ki (sets tx key image + message)
  3. Coordinator runs:  aperod wallet threshold generate-decoys
  4. Each signer runs:  aperod wallet threshold round1
  5. Each signer runs:  aperod wallet threshold round2
  6. Coordinator runs:  aperod wallet threshold combine

Signing-session JSON contains private scalar/blinding values. Encrypt it before
storing or exchanging it with: aperod wallet threshold encrypt-session
--session <plain.json> --out <encrypted.json>. All signing commands accept both
legacy plaintext sessions and encrypted sessions. Use the same path for
--session and --out to replace a plaintext session in place; a separate output
path leaves the original plaintext file unchanged.`,
}

var thresholdDKGInitCmd = &cobra.Command{
	Use:   "dkg-init",
	Short: "Initialize Feldman DKG Round 1 for one participant",
	RunE: func(cmd *cobra.Command, _ []string) error {
		index, _ := cmd.Flags().GetInt("index")
		threshold, _ := cmd.Flags().GetInt("threshold")
		total, _ := cmd.Flags().GetInt("total")
		stateOut, _ := cmd.Flags().GetString("state")
		commitOut, _ := cmd.Flags().GetString("commitment-out")
		sharesDir, _ := cmd.Flags().GetString("shares-dir")
		encrypt, _ := cmd.Flags().GetBool("encrypt")

		if stateOut == "" || commitOut == "" || sharesDir == "" {
			return fmt.Errorf("--state, --commitment-out, and --shares-dir are required")
		}
		password := ""
		var err error
		if encrypt {
			password, err = promptThresholdPassword(true)
			if err != nil {
				return err
			}
			defer func() { password = "" }()
		}

		p, err := wallet.NewDKGParticipant(index, threshold, total)
		if err != nil {
			return err
		}
		defer p.Destroy()
		st := p.ExportState()
		stateFile := cliDKGStateFile{
			Version:     1,
			Index:       st.Index,
			Threshold:   st.Threshold,
			Total:       st.Total,
			Coeffs:      make([]string, len(st.Coeffs)),
			Commitments: make([]string, len(st.Commitments)),
		}
		for i, c := range st.Coeffs {
			stateFile.Coeffs[i] = hex.EncodeToString(c[:])
			clear(st.Coeffs[i][:])
		}
		for i, c := range st.Commitments {
			stateFile.Commitments[i] = hex.EncodeToString(c[:])
		}
		defer func() {
			for i := range stateFile.Coeffs {
				stateFile.Coeffs[i] = ""
			}
		}()
		var stateErr error
		if encrypt {
			stateErr = writeThresholdSecretFile(stateOut, "dkg-state", stateFile, password)
		} else {
			stateErr = writeJSONFile(stateOut, stateFile, 0o600)
		}
		if stateErr != nil {
			return fmt.Errorf("write state: %w", stateErr)
		}

		comm := p.Round1Commitment()
		commFile := cliDKGCommitmentFile{
			Index:       comm.Index,
			Commitments: make([]string, len(comm.Commitments)),
		}
		for i, c := range comm.Commitments {
			commFile.Commitments[i] = hex.EncodeToString(c[:])
		}
		if err := writeJSONFile(commitOut, commFile, 0o644); err != nil {
			return fmt.Errorf("write commitment: %w", err)
		}

		if err := os.MkdirAll(sharesDir, 0o700); err != nil {
			return fmt.Errorf("create shares dir: %w", err)
		}
		for peer := 1; peer <= total; peer++ {
			sh, err := p.ShareFor(peer)
			if err != nil {
				return err
			}
			shFile := cliDKGPrivateShareFile{
				FromIndex: sh.FromIndex,
				ToIndex:   sh.ToIndex,
				Value:     hex.EncodeToString(sh.Value[:]),
			}
			clear(sh.Value[:])
			shPath := filepath.Join(sharesDir, fmt.Sprintf("share-from-%d-to-%d.json", index, peer))
			var writeErr error
			if encrypt {
				writeErr = writeThresholdSecretFile(shPath, "dkg-private-share", shFile, password)
			} else {
				writeErr = writeJSONFile(shPath, shFile, 0o600)
			}
			shFile.Value = ""
			if writeErr != nil {
				return fmt.Errorf("write share for peer %d: %w", peer, writeErr)
			}
		}

		fmt.Printf("DKG Round 1 complete for participant %d (%d-of-%d)\n", index, threshold, total)
		fmt.Printf("  State (keep private): %s\n", stateOut)
		fmt.Printf("  Public commitment:    %s\n", commitOut)
		fmt.Printf("  Peer shares dir:      %s\n", sharesDir)
		return nil
	},
}

var thresholdDKGFinalizeCmd = &cobra.Command{
	Use:   "dkg-finalize",
	Short: "Verify peer shares and finalize this participant's threshold share",
	RunE: func(cmd *cobra.Command, _ []string) error {
		statePath, _ := cmd.Flags().GetString("state")
		commitCSV, _ := cmd.Flags().GetString("commitments")
		sharesCSV, _ := cmd.Flags().GetString("shares")
		viewPrivHex, _ := cmd.Flags().GetString("shared-view-priv")
		outPath, _ := cmd.Flags().GetString("out")
		encrypt, _ := cmd.Flags().GetBool("encrypt")

		if statePath == "" || commitCSV == "" || sharesCSV == "" || viewPrivHex == "" || outPath == "" {
			return fmt.Errorf("--state, --commitments, --shares, --shared-view-priv, and --out are required")
		}
		outputPassword := ""
		var err error
		if encrypt {
			outputPassword, err = promptThresholdPassword(true)
			if err != nil {
				return err
			}
			defer func() { outputPassword = "" }()
		}

		var sf cliDKGStateFile
		if err := readThresholdSecretJSON(statePath, "dkg-state", &sf); err != nil {
			return fmt.Errorf("read DKG state: %w", err)
		}
		defer func() {
			for i := range sf.Coeffs {
				sf.Coeffs[i] = ""
			}
		}()
		wState := wallet.DKGParticipantState{
			Index:       sf.Index,
			Threshold:   sf.Threshold,
			Total:       sf.Total,
			Coeffs:      make([]crypto.Scalar32, len(sf.Coeffs)),
			Commitments: make([]crypto.Point32, len(sf.Commitments)),
		}
		for i, cs := range sf.Coeffs {
			b, err := decodeHex32(cs, fmt.Sprintf("coeffs[%d]", i))
			if err != nil {
				return err
			}
			wState.Coeffs[i] = b
		}
		for i, ps := range sf.Commitments {
			b, err := decodeHex32(ps, fmt.Sprintf("commitments[%d]", i))
			if err != nil {
				return err
			}
			wState.Commitments[i] = b
		}
		participant, err := wallet.ImportDKGParticipantState(wState)
		if err != nil {
			return err
		}
		defer participant.Destroy()
		defer func() {
			for i := range wState.Coeffs {
				clear(wState.Coeffs[i][:])
			}
		}()

		commitPaths := splitCSVPaths(commitCSV)
		commits := make([]wallet.DKGCommitment, 0, len(commitPaths))
		for _, cp := range commitPaths {
			var cf cliDKGCommitmentFile
			if err := readJSONFile(cp, &cf); err != nil {
				return fmt.Errorf("read commitment %s: %w", cp, err)
			}
			pts := make([]crypto.Point32, len(cf.Commitments))
			for i, ps := range cf.Commitments {
				b, err := decodeHex32(ps, fmt.Sprintf("commitments[%d]", i))
				if err != nil {
					return err
				}
				pts[i] = b
			}
			commits = append(commits, wallet.DKGCommitment{Index: cf.Index, Commitments: pts})
		}

		sharePaths := splitCSVPaths(sharesCSV)
		recShares := make([]wallet.DKGPrivateShare, 0, len(sharePaths))
		for _, sp := range sharePaths {
			var shf cliDKGPrivateShareFile
			if err := readThresholdSecretJSON(sp, "dkg-private-share", &shf); err != nil {
				return fmt.Errorf("read share %s: %w", sp, err)
			}
			val, err := decodeHex32(shf.Value, "value")
			shf.Value = ""
			if err != nil {
				return err
			}
			recShares = append(recShares, wallet.DKGPrivateShare{
				FromIndex: shf.FromIndex,
				ToIndex:   shf.ToIndex,
				Value:     val,
			})
			clear(val[:])
		}
		defer func() {
			for i := range recShares {
				clear(recShares[i].Value[:])
			}
		}()

		sharedViewPriv, err := decodeHex32(viewPrivHex, "shared-view-priv")
		if err != nil {
			return err
		}
		defer clear(sharedViewPriv[:])

		net := crypto.TestnetByte
		if flagNetwork == "mainnet" {
			net = crypto.MainnetByte
		}

		finalShare, err := participant.Finalize(commits, recShares, sharedViewPriv, net)
		if err != nil {
			return err
		}
		defer func() {
			clear(finalShare.SecretShare[:])
			clear(finalShare.SharedViewPriv[:])
		}()

		outFile := cliThresholdShareFile{
			Version:         1,
			Index:           finalShare.Index,
			Threshold:       finalShare.Threshold,
			Total:           finalShare.Total,
			SecretShare:     hex.EncodeToString(finalShare.SecretShare[:]),
			GroupSpendPub:   hex.EncodeToString(finalShare.GroupSpendPub[:]),
			ParticipantPubs: make([]string, len(finalShare.ParticipantPubs)),
			SharedViewPriv:  hex.EncodeToString(finalShare.SharedViewPriv[:]),
			SharedViewPub:   hex.EncodeToString(finalShare.SharedViewPub[:]),
			Network:         byte(finalShare.Network),
			Address:         string(finalShare.Address),
		}
		for i, pp := range finalShare.ParticipantPubs {
			outFile.ParticipantPubs[i] = hex.EncodeToString(pp[:])
		}
		var writeErr error
		if encrypt {
			writeErr = writeThresholdSecretFile(outPath, "participant-share", outFile, outputPassword)
		} else {
			writeErr = writeJSONFile(outPath, outFile, 0o600)
		}
		if writeErr != nil {
			return fmt.Errorf("write finalized share: %w", writeErr)
		}
		outFile.SecretShare = ""
		outFile.SharedViewPriv = ""
		for i := range outFile.ParticipantPubs {
			outFile.ParticipantPubs[i] = ""
		}

		// Shred temporary polynomial state now that finalization succeeded.
		overwriteAndRemove(statePath)

		fmt.Printf("DKG finalized for participant %d (%d-of-%d)\n", finalShare.Index, finalShare.Threshold, finalShare.Total)
		fmt.Printf("  Group Address:   %s\n", finalShare.Address)
		fmt.Printf("  Group Spend Pub: %s\n", outFile.GroupSpendPub)
		fmt.Printf("  Share file:      %s\n", outPath)
		return nil
	},
}

var thresholdEncryptSessionCmd = &cobra.Command{
	Use:   "encrypt-session",
	Short: "Encrypt a signing-session file before storing or exchanging it",
	RunE: func(cmd *cobra.Command, _ []string) error {
		sessionPath, _ := cmd.Flags().GetString("session")
		outPath, _ := cmd.Flags().GetString("out")
		if sessionPath == "" || outPath == "" {
			return fmt.Errorf("--session and --out are required")
		}
		session, err := loadThresholdSession(sessionPath)
		if err != nil {
			return err
		}
		defer clearThresholdSession(&session)
		password, err := promptThresholdPassword(true)
		if err != nil {
			return err
		}
		defer func() { password = "" }()
		file := thresholdSessionFileFromWallet(session)
		defer clearThresholdSessionFile(&file)
		inPlace := sameThresholdFilePath(sessionPath, outPath)
		if inPlace {
			info, err := os.Lstat(sessionPath)
			if err != nil {
				return fmt.Errorf("inspect signing-session path: %w", err)
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("in-place encryption does not support a symlink; choose a separate --out path")
			}
		}
		var writeErr error
		if inPlace {
			writeErr = replaceThresholdSecretFile(outPath, "signing-session", file, password)
		} else {
			writeErr = writeThresholdSecretFile(outPath, "signing-session", file, password)
		}
		if writeErr != nil {
			return fmt.Errorf("write encrypted signing session: %w", writeErr)
		}
		if inPlace {
			fmt.Printf("Encrypted signing session in place -> %s\n", outPath)
		} else {
			fmt.Printf("Encrypted signing session -> %s\n", outPath)
			fmt.Printf("Source file remains at %s; if it was plaintext, remove it after verifying the encrypted copy.\n", sessionPath)
		}
		return nil
	},
}

var thresholdPartialKICmd = &cobra.Command{
	Use:   "partial-ki",
	Short: "Compute this signer's Lagrange-weighted partial key image with DLEQ proof",
	RunE: func(cmd *cobra.Command, _ []string) error {
		sharePath, _ := cmd.Flags().GetString("share")
		sessionPath, _ := cmd.Flags().GetString("session")
		outPath, _ := cmd.Flags().GetString("out")
		if sharePath == "" || sessionPath == "" || outPath == "" {
			return fmt.Errorf("--share, --session, and --out are required")
		}
		share, err := loadThresholdShare(sharePath)
		if err != nil {
			return err
		}
		defer clearThresholdParticipantShare(&share)
		session, err := loadThresholdSession(sessionPath)
		if err != nil {
			return err
		}
		defer clearThresholdSession(&session)
		signer := wallet.NewThresholdCLSAGSigner(share)
		pki, err := signer.PartialKeyImage(session)
		if err != nil {
			return err
		}
		outFile := cliPartialKeyImageFile{
			Index:            pki.Index,
			PartialKI:        hex.EncodeToString(pki.PartialKI[:]),
			DLEQCommitmentG:  hex.EncodeToString(pki.DLEQProof.CommitmentG[:]),
			DLEQCommitmentHp: hex.EncodeToString(pki.DLEQProof.CommitmentHp[:]),
			DLEQResponse:     hex.EncodeToString(pki.DLEQProof.Response[:]),
		}
		if err := writeJSONFile(outPath, outFile, 0o644); err != nil {
			return fmt.Errorf("write partial KI: %w", err)
		}
		fmt.Printf("Partial key image generated for signer %d -> %s\n", pki.Index, outPath)
		return nil
	},
}

var thresholdAggregateKICmd = &cobra.Command{
	Use:   "aggregate-ki",
	Short: "Verify partial key image DLEQ proofs and aggregate the input key image",
	RunE: func(cmd *cobra.Command, _ []string) error {
		sharePath, _ := cmd.Flags().GetString("share")
		sessionPath, _ := cmd.Flags().GetString("session")
		partialKIsCSV, _ := cmd.Flags().GetString("partial-kis")
		outPath, _ := cmd.Flags().GetString("out")
		if sharePath == "" || sessionPath == "" || partialKIsCSV == "" {
			return fmt.Errorf("--share, --session, and --partial-kis are required")
		}
		share, err := loadThresholdShare(sharePath)
		if err != nil {
			return err
		}
		defer clearThresholdParticipantShare(&share)
		session, err := loadThresholdSession(sessionPath)
		if err != nil {
			return err
		}
		defer clearThresholdSession(&session)
		pkis, err := loadPartialKeyImages(partialKIsCSV)
		if err != nil {
			return err
		}
		ki, err := wallet.AggregateThresholdKeyImage(session, share.GroupSpendPub, share.ParticipantPubs, pkis)
		if err != nil {
			return err
		}
		kiHex := hex.EncodeToString(ki[:])
		if outPath != "" {
			if err := writeJSONFile(outPath, map[string]string{"key_image": kiHex}, 0o644); err != nil {
				return fmt.Errorf("write aggregated key image: %w", err)
			}
		}
		fmt.Printf("Aggregated KeyImage: %s\n", kiHex)
		return nil
	},
}

var thresholdGenerateDecoysCmd = &cobra.Command{
	Use:   "generate-decoys",
	Short: "Generate random CLSAG decoy responses for all non-real ring slots",
	RunE: func(cmd *cobra.Command, _ []string) error {
		realIdx, _ := cmd.Flags().GetInt("real-idx")
		outPath, _ := cmd.Flags().GetString("out")
		if outPath == "" {
			return fmt.Errorf("--out is required")
		}
		decoys, err := wallet.GenerateThresholdDecoyResponses(realIdx)
		if err != nil {
			return err
		}
		outFile := cliDecoysFile{
			RealIdx:   realIdx,
			Responses: make([]string, len(decoys)),
		}
		for i, d := range decoys {
			if i == realIdx {
				continue
			}
			outFile.Responses[i] = hex.EncodeToString(d[:])
		}
		if err := writeJSONFile(outPath, outFile, 0o644); err != nil {
			return fmt.Errorf("write decoys: %w", err)
		}
		fmt.Printf("Generated %d decoy responses (realIdx=%d) -> %s\n", len(decoys)-1, realIdx, outPath)
		return nil
	},
}

var thresholdRound1Cmd = &cobra.Command{
	Use:   "round1",
	Short: "Generate single-use FROST dual-nonce commitments for signing Round 1",
	Long: `Generate a Round 1 commitment and persist its encrypted single-use nonce.
If the CLI stops after saving the nonce but before writing the commitment, rerun
this command with --recover to rebuild the same commitment without generating a
new nonce.`,
	RunE: func(cmd *cobra.Command, _ []string) error {
		sharePath, _ := cmd.Flags().GetString("share")
		sessionPath, _ := cmd.Flags().GetString("session")
		nonceDir, _ := cmd.Flags().GetString("nonce-dir")
		outPath, _ := cmd.Flags().GetString("out")
		recoverExisting, _ := cmd.Flags().GetBool("recover")
		if sharePath == "" || sessionPath == "" || nonceDir == "" || outPath == "" {
			return fmt.Errorf("--share, --session, --nonce-dir, and --out are required")
		}
		share, err := loadThresholdShare(sharePath)
		if err != nil {
			return err
		}
		defer clearThresholdParticipantShare(&share)
		session, err := loadThresholdSession(sessionPath)
		if err != nil {
			return err
		}
		defer clearThresholdSession(&session)
		if err := os.MkdirAll(nonceDir, 0o700); err != nil {
			return fmt.Errorf("create nonce dir: %w", err)
		}
		noncePath, usedPath := nonceFilePaths(nonceDir, session.SessionID)
		if _, err := os.Stat(usedPath); err == nil {
			return fmt.Errorf("threshold CLSAG: session %x already completed (nonce reuse forbidden)", session.SessionID[:8])
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("inspect consumed marker: %w", err)
		}
		if recoverExisting {
			return recoverThresholdRound1Commitment(share, session, noncePath, outPath)
		}
		if _, err := os.Stat(noncePath); err == nil {
			return fmt.Errorf("threshold CLSAG: round 1 already started for session %x; use --recover to restore its commitment", session.SessionID[:8])
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("inspect pending nonce: %w", err)
		}

		password, err := promptThresholdPassword(true)
		if err != nil {
			return err
		}
		defer func() { password = "" }()

		signer := wallet.NewThresholdCLSAGSigner(share)
		defer signer.Destroy()
		comm, nonceState, err := signer.Round1WithState(session)
		if err != nil {
			return err
		}
		defer func() {
			clear(nonceState.D[:])
			clear(nonceState.E[:])
		}()

		nf := cliPendingNonceFile{
			Version:       1,
			SessionID:     hex.EncodeToString(nonceState.SessionID[:]),
			Index:         nonceState.Index,
			D:             hex.EncodeToString(nonceState.D[:]),
			E:             hex.EncodeToString(nonceState.E[:]),
			BindingDigest: hex.EncodeToString(nonceState.BindingDigest[:]),
		}
		clear(nonceState.D[:])
		clear(nonceState.E[:])

		payload, err := encodeThresholdSecret("pending-nonce", nf, password)
		if err != nil {
			return err
		}
		defer clear(payload)
		nf.D = ""
		nf.E = ""
		if thresholdRound1BeforeNonceCreate != nil {
			thresholdRound1BeforeNonceCreate()
		}
		// Atomic O_CREATE|O_EXCL ensures two concurrent round1 calls for the same session cannot overwrite nonces.
		// #nosec G304 -- Operator-provided local nonce store path.
		f, err := os.OpenFile(noncePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return fmt.Errorf("create single-use nonce file: %w", err)
		}
		if thresholdRound1AfterNonceCreate != nil {
			thresholdRound1AfterNonceCreate()
		}
		n, werr := f.Write(payload)
		if werr != nil {
			_ = f.Close()
			overwriteAndRemove(noncePath)
			return fmt.Errorf("write single-use nonce file: %w", werr)
		}
		if n != len(payload) {
			_ = f.Close()
			overwriteAndRemove(noncePath)
			return fmt.Errorf("write single-use nonce file: short write (%d bytes)", n)
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return fmt.Errorf("sync single-use nonce file: %w", err)
		}
		if cerr := f.Close(); cerr != nil {
			return fmt.Errorf("close single-use nonce file: %w", cerr)
		}
		if err := syncThresholdFileDirectory(noncePath); err != nil {
			return fmt.Errorf("persist single-use nonce file: %w", err)
		}
		if thresholdRound1AfterNoncePersist != nil {
			thresholdRound1AfterNoncePersist()
		}

		commFile := cliRound1CommitmentFile{
			Index: comm.Index,
			DL:    hex.EncodeToString(comm.DL[:]),
			DR:    hex.EncodeToString(comm.DR[:]),
			EL:    hex.EncodeToString(comm.EL[:]),
			ER:    hex.EncodeToString(comm.ER[:]),
		}
		if err := writeJSONFile(outPath, commFile, 0o644); err != nil {
			return fmt.Errorf("write round1 commitment: %w", err)
		}
		fmt.Printf("Round 1 commitment generated for signer %d -> %s\n", comm.Index, outPath)
		return nil
	},
}

var thresholdRound2Cmd = &cobra.Command{
	Use:   "round2",
	Short: "Verify transcript and produce this signer's partial CLSAG response (consumes single-use nonce)",
	RunE: func(cmd *cobra.Command, _ []string) error {
		sharePath, _ := cmd.Flags().GetString("share")
		sessionPath, _ := cmd.Flags().GetString("session")
		nonceDir, _ := cmd.Flags().GetString("nonce-dir")
		partialKIsCSV, _ := cmd.Flags().GetString("partial-kis")
		round1sCSV, _ := cmd.Flags().GetString("round1s")
		decoysPath, _ := cmd.Flags().GetString("decoys")
		outPath, _ := cmd.Flags().GetString("out")
		if sharePath == "" || sessionPath == "" || nonceDir == "" || partialKIsCSV == "" || round1sCSV == "" || decoysPath == "" || outPath == "" {
			return fmt.Errorf("--share, --session, --nonce-dir, --partial-kis, --round1s, --decoys, and --out are required")
		}
		share, err := loadThresholdShare(sharePath)
		if err != nil {
			return err
		}
		defer clearThresholdParticipantShare(&share)
		session, err := loadThresholdSession(sessionPath)
		if err != nil {
			return err
		}
		defer clearThresholdSession(&session)
		noncePath, usedPath := nonceFilePaths(nonceDir, session.SessionID)
		if _, err := os.Stat(usedPath); err == nil {
			return fmt.Errorf("threshold CLSAG: session %x already completed (nonce reuse forbidden)", session.SessionID[:8])
		}

		nonceData, err := readThresholdFile(noncePath)
		if err != nil {
			return fmt.Errorf("threshold CLSAG: no pending nonce for session %x: %w", session.SessionID[:8], err)
		}
		defer clear(nonceData)
		var nonceHeader struct {
			Format string `json:"format"`
		}
		if err := json.Unmarshal(nonceData, &nonceHeader); err != nil {
			return fmt.Errorf("read pending nonce: %w", err)
		}
		if nonceHeader.Format != "" && nonceHeader.Format != cliThresholdSecretFormat {
			return fmt.Errorf("unsupported threshold nonce format %q", nonceHeader.Format)
		}
		noncePassword := ""
		if nonceHeader.Format == cliThresholdSecretFormat {
			noncePassword, err = promptThresholdPassword(false)
			if err != nil {
				return err
			}
			defer func() { noncePassword = "" }()
		}

		// Persist the consumed marker and its directory entry before removing the
		// nonce or running Round2. Any persistence failure stops signing and keeps
		// the original nonce file in place.
		if err := consumeThresholdNonce(usedPath, noncePath); err != nil {
			if os.IsExist(err) {
				return fmt.Errorf("threshold CLSAG: session %x already consumed: %w", session.SessionID[:8], err)
			}
			return fmt.Errorf("threshold CLSAG: persist consumed state for session %x: %w", session.SessionID[:8], err)
		}

		var nf cliPendingNonceFile
		if err := decodeThresholdSecret(nonceData, "pending-nonce", noncePassword, &nf); err != nil {
			return fmt.Errorf("threshold CLSAG: decrypt pending nonce for session %x: %w", session.SessionID[:8], err)
		}
		defer func() {
			nf.D = ""
			nf.E = ""
		}()
		sid, err := decodeHex32(nf.SessionID, "nonce.session_id")
		if err != nil {
			return err
		}
		dBytes, err := decodeHex32(nf.D, "nonce.d")
		if err != nil {
			return err
		}
		defer clear(dBytes[:])
		eBytes, err := decodeHex32(nf.E, "nonce.e")
		if err != nil {
			return err
		}
		defer clear(eBytes[:])
		digest, err := decodeHex32(nf.BindingDigest, "nonce.binding_digest")
		if err != nil {
			return err
		}
		nonceState := &wallet.ThresholdPendingNonceState{
			SessionID:     sid,
			Index:         nf.Index,
			D:             dBytes,
			E:             eBytes,
			BindingDigest: digest,
		}
		defer func() {
			clear(nonceState.D[:])
			clear(nonceState.E[:])
		}()

		pkis, err := loadPartialKeyImages(partialKIsCSV)
		if err != nil {
			return err
		}
		r1s, err := loadRound1Commitments(round1sCSV)
		if err != nil {
			return err
		}
		decoys, err := loadDecoyResponses(decoysPath)
		if err != nil {
			return err
		}

		signer := wallet.NewThresholdCLSAGSigner(share)
		defer signer.Destroy()
		r2, err := signer.Round2WithState(session, nonceState, pkis, r1s, decoys)
		if err != nil {
			return err
		}
		outFile := cliRound2ShareFile{
			Index:    r2.Index,
			Response: hex.EncodeToString(r2.Response[:]),
		}
		if err := writeJSONFile(outPath, outFile, 0o644); err != nil {
			return fmt.Errorf("write round2 share: %w", err)
		}
		fmt.Printf("Round 2 partial response generated for signer %d -> %s\n", r2.Index, outPath)
		return nil
	},
}

var thresholdCombineCmd = &cobra.Command{
	Use:   "combine",
	Short: "Combine threshold Round-2 partial responses into a verified CLSAG signature",
	RunE: func(cmd *cobra.Command, _ []string) error {
		sharePath, _ := cmd.Flags().GetString("share")
		sessionPath, _ := cmd.Flags().GetString("session")
		partialKIsCSV, _ := cmd.Flags().GetString("partial-kis")
		round1sCSV, _ := cmd.Flags().GetString("round1s")
		decoysPath, _ := cmd.Flags().GetString("decoys")
		round2sCSV, _ := cmd.Flags().GetString("round2s")
		outPath, _ := cmd.Flags().GetString("out")
		if sharePath == "" || sessionPath == "" || partialKIsCSV == "" || round1sCSV == "" || decoysPath == "" || round2sCSV == "" || outPath == "" {
			return fmt.Errorf("--share, --session, --partial-kis, --round1s, --decoys, --round2s, and --out are required")
		}
		share, err := loadThresholdShare(sharePath)
		if err != nil {
			return err
		}
		defer clearThresholdParticipantShare(&share)
		session, err := loadThresholdSession(sessionPath)
		if err != nil {
			return err
		}
		defer clearThresholdSession(&session)
		pkis, err := loadPartialKeyImages(partialKIsCSV)
		if err != nil {
			return err
		}
		r1s, err := loadRound1Commitments(round1sCSV)
		if err != nil {
			return err
		}
		decoys, err := loadDecoyResponses(decoysPath)
		if err != nil {
			return err
		}
		r2s, err := loadRound2Shares(round2sCSV)
		if err != nil {
			return err
		}

		sig, err := wallet.CombineThresholdCLSAG(
			session,
			share.GroupSpendPub,
			share.ParticipantPubs,
			pkis,
			r1s,
			decoys,
			r2s,
		)
		if err != nil {
			return err
		}

		sigFile := cliCLSAGSignatureFile{
			C1:       hex.EncodeToString(sig.C1[:]),
			S:        make([]string, len(sig.S)),
			KeyImage: hex.EncodeToString(sig.KeyImage[:]),
			D:        hex.EncodeToString(sig.D[:]),
		}
		for i, s := range sig.S {
			sigFile.S[i] = hex.EncodeToString(s[:])
		}
		if err := writeJSONFile(outPath, sigFile, 0o644); err != nil {
			return fmt.Errorf("write CLSAG signature: %w", err)
		}
		fmt.Printf("Verified CLSAG signature assembled -> %s (key_image=%s)\n", outPath, sigFile.KeyImage[:16])
		return nil
	},
}

var thresholdNewViewKeyCmd = &cobra.Command{
	Use:   "new-view-key",
	Short: "Generate a fresh random shared view private key for DKG finalization",
	RunE: func(_ *cobra.Command, _ []string) error {
		var seed [64]byte
		if _, err := rand.Read(seed[:]); err != nil {
			return err
		}
		sc, err := edwards25519.NewScalar().SetUniformBytes(seed[:])
		if err != nil {
			return err
		}
		var priv crypto.Scalar32
		copy(priv[:], sc.Bytes())
		pub, err := crypto.PublicKeyFromPrivate(priv)
		if err != nil {
			return err
		}
		fmt.Printf("Shared View Private Key (share with participants): %s\n", hex.EncodeToString(priv[:]))
		fmt.Printf("Shared View Public Key:                            %s\n", hex.EncodeToString(pub[:]))
		return nil
	},
}

func init() {
	thresholdDKGInitCmd.Flags().Int("index", 1, "Participant index in [1..total]")
	thresholdDKGInitCmd.Flags().Int("threshold", 2, "Signing threshold t (>= 2)")
	thresholdDKGInitCmd.Flags().Int("total", 3, "Total participants n (>= threshold)")
	thresholdDKGInitCmd.Flags().String("state", "", "Output path for private DKG state (0600)")
	thresholdDKGInitCmd.Flags().String("commitment-out", "", "Output path for public Feldman commitment JSON")
	thresholdDKGInitCmd.Flags().String("shares-dir", "", "Output directory for per-peer private share files")
	thresholdDKGInitCmd.Flags().Bool("encrypt", false, "Encrypt private state and peer shares; recipients need this password")

	thresholdDKGFinalizeCmd.Flags().String("state", "", "Path to private DKG state from dkg-init")
	thresholdDKGFinalizeCmd.Flags().String("commitments", "", "Comma-separated paths to all n public commitment JSON files")
	thresholdDKGFinalizeCmd.Flags().String("shares", "", "Comma-separated paths to all n received private share JSON files")
	thresholdDKGFinalizeCmd.Flags().String("shared-view-priv", "", "Shared view private key hex (32 bytes)")
	thresholdDKGFinalizeCmd.Flags().String("out", "", "Output path for finalized participant share (0600)")
	thresholdDKGFinalizeCmd.Flags().Bool("encrypt", false, "Encrypt the finalized participant share with a prompted password")

	thresholdEncryptSessionCmd.Flags().String("session", "", "Path to plaintext or encrypted signing-session JSON")
	thresholdEncryptSessionCmd.Flags().String("out", "", "Output path (use the same path as --session for in-place encryption)")

	thresholdPartialKICmd.Flags().String("share", "", "Path to participant share JSON")
	thresholdPartialKICmd.Flags().String("session", "", "Path to signing session JSON")
	thresholdPartialKICmd.Flags().String("out", "", "Output path for partial key image JSON")

	thresholdAggregateKICmd.Flags().String("share", "", "Path to any participant share JSON (public group metadata)")
	thresholdAggregateKICmd.Flags().String("session", "", "Path to signing session JSON")
	thresholdAggregateKICmd.Flags().String("partial-kis", "", "Comma-separated paths to t partial key image JSON files")
	thresholdAggregateKICmd.Flags().String("out", "", "Optional output path for aggregated key image JSON")

	thresholdGenerateDecoysCmd.Flags().Int("real-idx", 0, "Real input index in the ring [0..RingSize-1]")
	thresholdGenerateDecoysCmd.Flags().String("out", "", "Output path for decoy responses JSON")

	thresholdRound1Cmd.Flags().String("share", "", "Path to participant share JSON")
	thresholdRound1Cmd.Flags().String("session", "", "Path to signing session JSON (must include Message)")
	thresholdRound1Cmd.Flags().String("nonce-dir", "", "Directory for single-use nonce state files (0700)")
	thresholdRound1Cmd.Flags().String("out", "", "Output path for Round 1 commitment JSON")
	thresholdRound1Cmd.Flags().Bool("recover", false, "Rebuild the commitment from an existing nonce without generating a new nonce")

	thresholdRound2Cmd.Flags().String("share", "", "Path to participant share JSON")
	thresholdRound2Cmd.Flags().String("session", "", "Path to signing session JSON (must match Round 1 exactly)")
	thresholdRound2Cmd.Flags().String("nonce-dir", "", "Directory containing the single-use nonce state from Round 1")
	thresholdRound2Cmd.Flags().String("partial-kis", "", "Comma-separated paths to t partial key image JSON files")
	thresholdRound2Cmd.Flags().String("round1s", "", "Comma-separated paths to t Round 1 commitment JSON files")
	thresholdRound2Cmd.Flags().String("decoys", "", "Path to decoy responses JSON")
	thresholdRound2Cmd.Flags().String("out", "", "Output path for Round 2 partial response JSON")

	thresholdCombineCmd.Flags().String("share", "", "Path to any participant share JSON (public group metadata)")
	thresholdCombineCmd.Flags().String("session", "", "Path to signing session JSON")
	thresholdCombineCmd.Flags().String("partial-kis", "", "Comma-separated paths to t partial key image JSON files")
	thresholdCombineCmd.Flags().String("round1s", "", "Comma-separated paths to t Round 1 commitment JSON files")
	thresholdCombineCmd.Flags().String("decoys", "", "Path to decoy responses JSON")
	thresholdCombineCmd.Flags().String("round2s", "", "Comma-separated paths to t Round 2 partial response JSON files")
	thresholdCombineCmd.Flags().String("out", "", "Output path for assembled verified CLSAG signature JSON")

	walletThresholdCmd.AddCommand(
		thresholdNewViewKeyCmd,
		thresholdDKGInitCmd,
		thresholdDKGFinalizeCmd,
		thresholdEncryptSessionCmd,
		thresholdPartialKICmd,
		thresholdAggregateKICmd,
		thresholdGenerateDecoysCmd,
		thresholdRound1Cmd,
		thresholdRound2Cmd,
		thresholdCombineCmd,
	)
	walletCmd.AddCommand(walletThresholdCmd)
}
