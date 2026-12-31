package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"
	"io"

	"github.com/aperod/aperod/crypto"
)

// SlashStateCheckpointVersion identifies the canonical v1 slash-state checkpoint format.
const (
	SlashStateCheckpointVersion    uint8 = 1
	slashStateCheckpointDomain           = "aperod/slash-state-checkpoint/v1"
	slashStateSectionDomain              = "aperod/slash-state-section/v1"
	slashStateRootDomain                 = "aperod/slash-state-root/v1"
	slashStateCheckpointMaxSigners       = 512
)

// slashStateCheckpointSections is consensus schema. Adding or removing a
// state domain requires a new checkpoint version; callers cannot omit a domain
// and still obtain a valid v1 root.
var slashStateCheckpointSections = [...]string{
	"avm-state",
	"chain-rules",
	"economic-state",
	"finality-state",
	"inactivity-state",
	"lpod-state",
	"participation-state",
	"sale-state",
	"slash-state",
	"staking-state",
	"tip-state",
	"utxo-state",
	"validator-registry",
	"vesting-state",
}

// SlashStateCheckpointSections returns the exact ordered domains required by
// version 1. The returned slice is detached from the consensus schema.
func SlashStateCheckpointSections() []string {
	return append([]string(nil), slashStateCheckpointSections[:]...)
}

// SlashStateSection commits to one canonical, versioned serialization of a
// consensus state domain. Digest must be produced from that domain's complete
// canonical serialization, not an operator-selected subset.
type SlashStateSection struct {
	Name   string        `json:"name"`
	Digest crypto.Hash32 `json:"digest"`
}

// SlashStateAttestation is a validator's signature over the complete
// checkpoint statement and the independently supplied historical committee.
type SlashStateAttestation struct {
	Validator crypto.ValidatorPubKey `json:"validator"`
	Signature []byte                 `json:"signature"`
}

// SlashStateCheckpoint binds the state immediately before ActivationHeight to
// the canonical block parent and a strict quorum of the historical committee.
// It is only an attested trust boundary: it does not itself reconstruct or
// prove the completeness of the state-domain serializations.
type SlashStateCheckpoint struct {
	Version          uint8                   `json:"version"`
	Genesis          crypto.Hash32           `json:"genesis"`
	ActivationHeight uint64                  `json:"activation_height"`
	Height           uint64                  `json:"height"`
	BlockHash        crypto.Hash32           `json:"block_hash"`
	StateRoot        crypto.Hash32           `json:"state_root"`
	Sections         []SlashStateSection     `json:"sections"`
	Attestations     []SlashStateAttestation `json:"attestations"`
}

// SlashStateSectionDigest hashes the complete canonical serialization supplied
// by the consensus-state exporter for one required domain.
func SlashStateSectionDigest(name string, canonicalState []byte) (crypto.Hash32, error) {
	return SlashStateSectionDigestFromReader(name, uint64(len(canonicalState)), bytes.NewReader(canonicalState))
}

// SlashStateSectionDigestFromReader hashes a caller-supplied canonical
// serialization without requiring the complete consensus state in memory.
// stateLength is part of the commitment; the reader must provide exactly that
// many bytes from the deterministic serialization.
func SlashStateSectionDigestFromReader(name string, stateLength uint64, canonicalState io.Reader) (crypto.Hash32, error) {
	if canonicalState == nil {
		return crypto.Hash32{}, fmt.Errorf("slash state checkpoint: state section reader is required")
	}
	if stateLength > uint64(1<<63-1) {
		return crypto.Hash32{}, fmt.Errorf("slash state checkpoint: state section length exceeds supported range")
	}
	digestWriter, finish, err := NewSlashStateSectionDigestWriter(name, stateLength)
	if err != nil {
		return crypto.Hash32{}, err
	}
	written, err := io.CopyN(digestWriter, canonicalState, int64(stateLength)) // #nosec G115 -- stateLength is bounded to MaxInt64 immediately above.
	if err != nil {
		return crypto.Hash32{}, fmt.Errorf("slash state checkpoint: incomplete state section %q: %w", name, err)
	}
	if written < 0 || uint64(written) != stateLength { // #nosec G115 -- reject negative CopyN counts before converting to uint64.
		return crypto.Hash32{}, fmt.Errorf("slash state checkpoint: incomplete state section %q", name)
	}
	var extra [1]byte
	n, err := io.ReadFull(canonicalState, extra[:])
	if n != 0 || err == nil {
		return crypto.Hash32{}, fmt.Errorf("slash state checkpoint: trailing bytes in state section %q", name)
	}
	if err != io.EOF {
		return crypto.Hash32{}, fmt.Errorf("slash state checkpoint: read state section %q boundary: %w", name, err)
	}
	return finish()
}

// NewSlashStateSectionDigestWriter returns the streaming hash writer for one
// canonical section. Callers must write exactly stateLength bytes before
// invoking finish. The name and length are bound into the digest.
func NewSlashStateSectionDigestWriter(
	name string,
	stateLength uint64,
) (writer io.Writer, finish func() (crypto.Hash32, error), err error) {
	if !isSlashStateCheckpointSection(name) {
		return nil, nil, fmt.Errorf("slash state checkpoint: unknown state section %q", name)
	}
	if len(name) == 0 || len(name) > 255 {
		return nil, nil, fmt.Errorf("slash state checkpoint: invalid state section name length")
	}
	if stateLength > uint64(1<<63-1) {
		return nil, nil, fmt.Errorf("slash state checkpoint: state section length exceeds supported range")
	}
	h := sha256.New()
	_, _ = h.Write([]byte(slashStateSectionDomain))
	_, _ = h.Write([]byte{byte(len(name))}) // #nosec G115 -- the section name length is checked to fit in one byte above.
	_, _ = h.Write([]byte(name))
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], stateLength)
	_, _ = h.Write(length[:])
	w := &slashStateSectionHashWriter{hash: h, remaining: stateLength}
	return w, func() (crypto.Hash32, error) {
		if w.remaining != 0 {
			return crypto.Hash32{}, fmt.Errorf("slash state checkpoint: incomplete state section %q", name)
		}
		var digest crypto.Hash32
		copy(digest[:], h.Sum(nil))
		return digest, nil
	}, nil
}

type slashStateSectionHashWriter struct {
	hash      hash.Hash
	remaining uint64
}

func (w *slashStateSectionHashWriter) Write(p []byte) (int, error) {
	if uint64(len(p)) > w.remaining {
		return 0, fmt.Errorf("slash state checkpoint: state section exceeds declared length")
	}
	n, err := w.hash.Write(p)
	if n < 0 || n > len(p) {
		return 0, fmt.Errorf("slash state checkpoint: digest writer returned an invalid byte count")
	}
	w.remaining -= uint64(n) // #nosec G115 -- n is checked nonnegative and bounded by p, which is bounded by remaining.
	return n, err
}

// ComputeSlashStateRoot returns the v1 root and rejects missing, extra,
// reordered, duplicate, or empty-domain commitments.
func ComputeSlashStateRoot(sections []SlashStateSection) (crypto.Hash32, error) {
	if len(sections) != len(slashStateCheckpointSections) {
		return crypto.Hash32{}, fmt.Errorf("slash state checkpoint: exactly %d state sections required", len(slashStateCheckpointSections))
	}
	encoded := make([]byte, 0, len(sections)*(1+32))
	for i, required := range slashStateCheckpointSections {
		section := sections[i]
		if section.Name != required || section.Digest == (crypto.Hash32{}) {
			return crypto.Hash32{}, fmt.Errorf("slash state checkpoint: missing, malformed, or non-canonical section %q", required)
		}
		encoded = append(encoded, byte(len(section.Name))) // #nosec G115 -- section.Name equals the fixed schema name above.
		encoded = append(encoded, section.Name...)
		encoded = append(encoded, section.Digest[:]...)
	}
	return crypto.HashBytes([]byte(slashStateRootDomain), encoded), nil
}

// SlashStateCheckpointMessage computes the signed statement. The historical
// committee and threshold are included, preventing certificate replay under a
// different committee or quorum policy.
func SlashStateCheckpointMessage(
	checkpoint SlashStateCheckpoint,
	committee []crypto.ValidatorPubKey,
	thresholdPPM uint32,
) (crypto.Hash32, error) {
	if err := validateSlashStateCheckpointShape(checkpoint); err != nil {
		return crypto.Hash32{}, err
	}
	committeeRoot, err := slashStateCommitteeRoot(committee, thresholdPPM)
	if err != nil {
		return crypto.Hash32{}, err
	}
	var fixed [1 + 32 + 8 + 8 + 32 + 32 + 32 + 4]byte
	offset := 0
	fixed[offset] = checkpoint.Version
	offset++
	copy(fixed[offset:], checkpoint.Genesis[:])
	offset += 32
	binary.BigEndian.PutUint64(fixed[offset:], checkpoint.ActivationHeight)
	offset += 8
	binary.BigEndian.PutUint64(fixed[offset:], checkpoint.Height)
	offset += 8
	copy(fixed[offset:], checkpoint.BlockHash[:])
	offset += 32
	copy(fixed[offset:], checkpoint.StateRoot[:])
	offset += 32
	copy(fixed[offset:], committeeRoot[:])
	offset += 32
	binary.BigEndian.PutUint32(fixed[offset:], thresholdPPM)
	return crypto.HashBytes([]byte(slashStateCheckpointDomain), fixed[:]), nil
}

// VerifySlashStateCheckpoint validates the checkpoint's exact fork boundary,
// canonical parent identity, complete section schema, and strict committee
// quorum. expectedCanonicalHash and committee must come from independently
// authenticated canonical history; a copied local snapshot is not sufficient.
func VerifySlashStateCheckpoint(
	checkpoint SlashStateCheckpoint,
	expectedGenesis crypto.Hash32,
	activationHeight uint64,
	expectedCanonicalHash crypto.Hash32,
	committee []crypto.ValidatorPubKey,
	thresholdPPM uint32,
) error {
	if err := validateSlashStateCheckpointShape(checkpoint); err != nil {
		return err
	}
	if expectedGenesis == (crypto.Hash32{}) || expectedCanonicalHash == (crypto.Hash32{}) ||
		checkpoint.Genesis != expectedGenesis || activationHeight < 2 ||
		checkpoint.ActivationHeight != activationHeight ||
		checkpoint.Height != activationHeight-1 || checkpoint.BlockHash != expectedCanonicalHash {
		return fmt.Errorf("slash state checkpoint: chain, activation boundary, or canonical parent mismatch")
	}
	message, err := SlashStateCheckpointMessage(checkpoint, committee, thresholdPPM)
	if err != nil {
		return err
	}
	required, err := RequiredFinalityVotes(len(committee), thresholdPPM)
	if err != nil || required > len(committee) {
		return fmt.Errorf("slash state checkpoint: invalid committee quorum")
	}

	member := make(map[string]struct{}, len(committee))
	for _, pub := range committee {
		member[string(pub)] = struct{}{}
	}
	valid := 0
	for i, attestation := range checkpoint.Attestations {
		if len(attestation.Validator) != 32 || len(attestation.Signature) != 64 ||
			(i > 0 && bytes.Compare(checkpoint.Attestations[i-1].Validator, attestation.Validator) >= 0) {
			return fmt.Errorf("slash state checkpoint: attestations must be fixed-size and uniquely sorted")
		}
		if _, ok := member[string(attestation.Validator)]; !ok ||
			!attestation.Validator.Verify(message, attestation.Signature) {
			return fmt.Errorf("slash state checkpoint: invalid or unauthorized attestation")
		}
		valid++
	}
	if valid < required {
		return fmt.Errorf("slash state checkpoint: quorum not met: have %d, need %d", valid, required)
	}
	return nil
}

// MarshalBinary returns the unique bounded v1 encoding for durable storage.
func (checkpoint SlashStateCheckpoint) MarshalBinary() ([]byte, error) {
	if err := validateSlashStateCheckpointShape(checkpoint); err != nil {
		return nil, err
	}
	if len(checkpoint.Attestations) > slashStateCheckpointMaxSigners {
		return nil, fmt.Errorf("slash state checkpoint: too many attestations")
	}
	size := 1 + 32 + 8 + 8 + 32 + 32 + 1
	for _, section := range checkpoint.Sections {
		size += 1 + len(section.Name) + 32
	}
	size += len(checkpoint.Attestations) * (32 + 64)
	encoded := make([]byte, 0, size)
	encoded = append(encoded, checkpoint.Version)
	encoded = append(encoded, checkpoint.Genesis[:]...)
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], checkpoint.ActivationHeight)
	encoded = append(encoded, u64[:]...)
	binary.BigEndian.PutUint64(u64[:], checkpoint.Height)
	encoded = append(encoded, u64[:]...)
	encoded = append(encoded, checkpoint.BlockHash[:]...)
	encoded = append(encoded, checkpoint.StateRoot[:]...)
	encoded = append(encoded, byte(len(checkpoint.Sections))) // #nosec G115 -- checkpoint shape fixes the section count to the 14-entry schema.
	for _, section := range checkpoint.Sections {
		encoded = append(encoded, byte(len(section.Name))) // #nosec G115 -- checkpoint shape restricts names to fixed schema strings.
		encoded = append(encoded, section.Name...)
		encoded = append(encoded, section.Digest[:]...)
	}
	var u16 [2]byte
	binary.BigEndian.PutUint16(u16[:], uint16(len(checkpoint.Attestations))) // #nosec G115 -- checkpoint shape caps signers at 512.
	encoded = append(encoded, u16[:]...)
	for _, attestation := range checkpoint.Attestations {
		encoded = append(encoded, attestation.Validator...)
		encoded = append(encoded, attestation.Signature...)
	}
	return encoded, nil
}

// DecodeSlashStateCheckpoint accepts only the canonical, bounded v1 encoding.
func DecodeSlashStateCheckpoint(encoded []byte) (SlashStateCheckpoint, error) {
	var checkpoint SlashStateCheckpoint
	const fixedSize = 1 + 32 + 8 + 8 + 32 + 32 + 1 + 2
	if len(encoded) < fixedSize {
		return checkpoint, fmt.Errorf("slash state checkpoint: truncated encoding")
	}
	offset := 0
	checkpoint.Version = encoded[offset]
	offset++
	copy(checkpoint.Genesis[:], encoded[offset:offset+32])
	offset += 32
	checkpoint.ActivationHeight = binary.BigEndian.Uint64(encoded[offset:])
	offset += 8
	checkpoint.Height = binary.BigEndian.Uint64(encoded[offset:])
	offset += 8
	copy(checkpoint.BlockHash[:], encoded[offset:offset+32])
	offset += 32
	copy(checkpoint.StateRoot[:], encoded[offset:offset+32])
	offset += 32
	sectionCount := int(encoded[offset])
	offset++
	if sectionCount != len(slashStateCheckpointSections) {
		return checkpoint, fmt.Errorf("slash state checkpoint: wrong state section count")
	}
	checkpoint.Sections = make([]SlashStateSection, sectionCount)
	for i := range checkpoint.Sections {
		if offset >= len(encoded) {
			return SlashStateCheckpoint{}, fmt.Errorf("slash state checkpoint: truncated state section")
		}
		nameLen := int(encoded[offset])
		offset++
		if nameLen == 0 || offset+nameLen+32 > len(encoded) {
			return SlashStateCheckpoint{}, fmt.Errorf("slash state checkpoint: malformed state section")
		}
		checkpoint.Sections[i].Name = string(encoded[offset : offset+nameLen])
		offset += nameLen
		copy(checkpoint.Sections[i].Digest[:], encoded[offset:offset+32])
		offset += 32
	}
	if offset+2 > len(encoded) {
		return SlashStateCheckpoint{}, fmt.Errorf("slash state checkpoint: missing attestation count")
	}
	attestationCount := int(binary.BigEndian.Uint16(encoded[offset:]))
	offset += 2
	if attestationCount > slashStateCheckpointMaxSigners ||
		len(encoded)-offset != attestationCount*(32+64) {
		return SlashStateCheckpoint{}, fmt.Errorf("slash state checkpoint: malformed attestation payload")
	}
	checkpoint.Attestations = make([]SlashStateAttestation, attestationCount)
	for i := range checkpoint.Attestations {
		checkpoint.Attestations[i].Validator = append(
			crypto.ValidatorPubKey(nil), encoded[offset:offset+32]...)
		offset += 32
		checkpoint.Attestations[i].Signature = append([]byte(nil), encoded[offset:offset+64]...)
		offset += 64
	}
	if err := validateSlashStateCheckpointShape(checkpoint); err != nil {
		return SlashStateCheckpoint{}, err
	}
	return checkpoint, nil
}

func validateSlashStateCheckpointShape(checkpoint SlashStateCheckpoint) error {
	if checkpoint.Version != SlashStateCheckpointVersion ||
		checkpoint.Genesis == (crypto.Hash32{}) || checkpoint.ActivationHeight < 2 ||
		checkpoint.Height != checkpoint.ActivationHeight-1 ||
		checkpoint.BlockHash == (crypto.Hash32{}) || checkpoint.StateRoot == (crypto.Hash32{}) {
		return fmt.Errorf("slash state checkpoint: invalid version, chain, height, or root")
	}
	root, err := ComputeSlashStateRoot(checkpoint.Sections)
	if err != nil {
		return err
	}
	if root != checkpoint.StateRoot {
		return fmt.Errorf("slash state checkpoint: state root does not match its sections")
	}
	if len(checkpoint.Attestations) > slashStateCheckpointMaxSigners {
		return fmt.Errorf("slash state checkpoint: too many attestations")
	}
	for i, attestation := range checkpoint.Attestations {
		if len(attestation.Validator) != 32 || len(attestation.Signature) != 64 ||
			(i > 0 && bytes.Compare(checkpoint.Attestations[i-1].Validator, attestation.Validator) >= 0) {
			return fmt.Errorf("slash state checkpoint: attestations must be fixed-size and uniquely sorted")
		}
	}
	return nil
}

func slashStateCommitteeRoot(committee []crypto.ValidatorPubKey, thresholdPPM uint32) (crypto.Hash32, error) {
	if len(committee) == 0 || len(committee) > slashStateCheckpointMaxSigners ||
		thresholdPPM == 0 || thresholdPPM > 1_000_000 {
		return crypto.Hash32{}, fmt.Errorf("slash state checkpoint: invalid committee or threshold")
	}
	encoded := make([]byte, 0, len(committee)*32+6)
	var count [2]byte
	binary.BigEndian.PutUint16(count[:], uint16(len(committee))) // #nosec G115 -- committee length is capped at 512 above.
	encoded = append(encoded, count[:]...)
	var threshold [4]byte
	binary.BigEndian.PutUint32(threshold[:], thresholdPPM)
	encoded = append(encoded, threshold[:]...)
	for i, pub := range committee {
		if len(pub) != 32 || (i > 0 && bytes.Compare(committee[i-1], pub) >= 0) {
			return crypto.Hash32{}, fmt.Errorf("slash state checkpoint: committee must be fixed-size, unique, and sorted")
		}
		encoded = append(encoded, pub...)
	}
	return crypto.HashBytes([]byte("aperod/slash-state-committee/v1"), encoded), nil
}

func isSlashStateCheckpointSection(name string) bool {
	for _, required := range slashStateCheckpointSections {
		if name == required {
			return true
		}
	}
	return false
}
