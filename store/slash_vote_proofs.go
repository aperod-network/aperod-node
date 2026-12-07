package store

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

const pendingSlashVotePrefix = "finality/pending-slash-vote/v1/"

// SlashVoteRules are trusted local fork rules, never fields supplied by a
// remote proof submitter. Zero activation keeps future proof admission closed.
type SlashVoteRules struct {
	Genesis          crypto.Hash32
	ActivationHeight uint64
	AuthorityFork    *core.ValidatorAuthorityFork
	// ValidateConflictingCandidate must apply the complete historical consensus
	// rules to the noncanonical candidate. Structural/header validity alone is
	// insufficient to authorize a monetary penalty.
	ValidateConflictingCandidate func(canonical, conflicting core.Block) error
}

// PendingSlashVoteRef identifies immutable evidence, NOT a monetary receipt.
// Different pairs can share EventID; canonical debit must fence EventID once.
type PendingSlashVoteRef struct {
	EventID   crypto.Hash32
	ProofHash crypto.Hash32
}

func pendingSlashVoteKey(ref PendingSlashVoteRef) []byte {
	key := make([]byte, len(pendingSlashVotePrefix)+64)
	copy(key, pendingSlashVotePrefix)
	copy(key[len(pendingSlashVotePrefix):], ref.EventID[:])
	copy(key[len(pendingSlashVotePrefix)+32:], ref.ProofHash[:])
	return key
}

// VerifyPendingSlashVoteProof builds the historical context from one native
// LevelDB snapshot. Caller-supplied committees, anchors or inclusion heights
// cannot replace durable canonical records. This does not attest missing
// history, process a transaction, or authorize a production activation.
func (d *DB) VerifyPendingSlashVoteProof(proof core.SlashVoteProof, rules SlashVoteRules) (core.VerifiedSlashVoteProof, error) {
	var empty core.VerifiedSlashVoteProof
	if rules.Genesis == (crypto.Hash32{}) || rules.ActivationHeight == 0 {
		return empty, fmt.Errorf("slash vote store: explicit trusted genesis and activation required")
	}
	if rules.ValidateConflictingCandidate == nil {
		return empty, fmt.Errorf("slash vote store: complete conflicting-candidate validation is required")
	}
	snapshot, err := d.db.GetSnapshot()
	if err != nil {
		return empty, err
	}
	defer snapshot.Release()
	get := func(key []byte) ([]byte, error) { return snapshot.Get(key, nil) }
	genesis, err := get(heightKey(0))
	if err != nil || !bytes.Equal(genesis, rules.Genesis[:]) {
		return empty, fmt.Errorf("slash vote store: canonical genesis pin mismatch: %v", err)
	}
	// Compare the pinned genesis index, not a retrospectively rehashed modern
	// header: deployed historical genesis encodings predate the oracle field.
	tipHeightBytes, err := get(append(append([]byte(nil), prefixMeta...), []byte("tip/height")...))
	if err != nil || len(tipHeightBytes) != 8 {
		return empty, fmt.Errorf("slash vote store: missing or malformed tip height: %v", err)
	}
	tipHeight := binary.LittleEndian.Uint64(tipHeightBytes)
	if tipHeight == math.MaxUint64 {
		return empty, fmt.Errorf("slash vote store: no next inclusion height")
	}
	tipHash, err := get(append(append([]byte(nil), prefixMeta...), []byte("tip/hash")...))
	if err != nil || len(tipHash) != 32 {
		return empty, fmt.Errorf("slash vote store: missing or malformed tip hash: %v", err)
	}
	tipIndex, err := get(heightKey(tipHeight))
	if err != nil || !bytes.Equal(tipHash, tipIndex) {
		return empty, fmt.Errorf("slash vote store: tip differs from canonical height index: %v", err)
	}
	index, err := get(heightKey(proof.Height))
	if err != nil || len(index) != 32 {
		return empty, fmt.Errorf("slash vote store: missing canonical offense index: %v", err)
	}
	raw, err := get(append(append([]byte(nil), prefixBlock...), index...))
	if err != nil {
		return empty, fmt.Errorf("slash vote store: canonical offense body: %w", err)
	}
	var canonicalBlock core.Block
	if err := json.Unmarshal(raw, &canonicalBlock); err != nil {
		return empty, fmt.Errorf("slash vote store: malformed canonical block: %w", err)
	}
	hash := canonicalBlock.Header.Hash()
	if canonicalBlock.Header.Height != proof.Height || !bytes.Equal(hash[:], index) {
		return empty, fmt.Errorf("slash vote store: pruned or mismatched canonical offense header")
	}
	if err := canonicalBlock.Validate(); err != nil {
		return empty, fmt.Errorf("slash vote store: malformed canonical offense block: %w", err)
	}
	epoch := proof.Height / core.EpochLength
	rawCommittee, err := get(finalityCommitteeKey(epoch))
	if err != nil {
		return empty, fmt.Errorf("slash vote store: missing historical committee: %w", err)
	}
	var committee FinalityCommitteeSnapshot
	if err := json.Unmarshal(rawCommittee, &committee); err != nil {
		return empty, fmt.Errorf("slash vote store: malformed historical committee: %w", err)
	}
	if err := validateFinalityCommitteeSnapshot(committee, epoch); err != nil {
		return empty, err
	}
	conflictingHash := proof.BlockHash1
	if proof.BlockHash1 == hash {
		conflictingHash = proof.BlockHash2
	}
	conflictingRaw, err := get(append(append([]byte(nil), prefixBlock...), conflictingHash[:]...))
	if err != nil {
		return empty, fmt.Errorf("slash vote store: conflicting candidate body: %w", err)
	}
	var conflictingBlock core.Block
	if err := json.Unmarshal(conflictingRaw, &conflictingBlock); err != nil {
		return empty, fmt.Errorf("slash vote store: malformed conflicting candidate: %w", err)
	}
	if conflictingBlock.Header.Height != proof.Height ||
		conflictingBlock.Header.Round != proof.Round ||
		conflictingBlock.Hash() != conflictingHash {
		return empty, fmt.Errorf("slash vote store: conflicting candidate body does not match proof context")
	}
	return core.VerifySlashVoteProof(proof, core.SlashVoteContext{
		Genesis: rules.Genesis, ActivationHeight: rules.ActivationHeight,
		InclusionHeight: tipHeight + 1, CanonicalHeader: canonicalBlock.Header,
		Committee: committee.Validators, AuthorityFork: rules.AuthorityFork,
		ValidateConflictingCandidate: func(height uint64, round uint32, candidateHash crypto.Hash32) error {
			if candidateHash != conflictingHash || height != conflictingBlock.Header.Height ||
				round != conflictingBlock.Header.Round {
				return fmt.Errorf("conflicting candidate does not match proof body")
			}
			if err := conflictingBlock.Validate(); err != nil {
				return fmt.Errorf("conflicting candidate structural validation: %w", err)
			}
			return rules.ValidateConflictingCandidate(canonicalBlock, conflictingBlock)
		},
	})
}

// SavePendingSlashVoteProof verifies and fsyncs content-addressed evidence.
// No stake, burn, canonical-tip or monetary replay-fence state is modified.
func (d *DB) SavePendingSlashVoteProof(proof core.SlashVoteProof, rules SlashVoteRules) (PendingSlashVoteRef, error) {
	verified, err := d.VerifyPendingSlashVoteProof(proof, rules)
	if err != nil {
		return PendingSlashVoteRef{}, err
	}
	raw, err := verified.Evidence().MarshalBinary()
	if err != nil {
		return PendingSlashVoteRef{}, err
	}
	ref := PendingSlashVoteRef{EventID: verified.EventID(), ProofHash: crypto.HashBytes(raw)}
	key := pendingSlashVoteKey(ref)
	prior, err := d.get(key)
	if err != nil {
		return PendingSlashVoteRef{}, err
	}
	if prior != nil && !bytes.Equal(prior, raw) {
		return PendingSlashVoteRef{}, fmt.Errorf("slash vote store: immutable evidence content mismatch")
	}
	// Concurrent stores of this key can only write identical verified bytes.
	if err := d.putSync(key, raw); err != nil {
		return PendingSlashVoteRef{}, err
	}
	return ref, nil
}

// LoadPendingSlashVoteProof verifies both the content address and current
// canonical context. A stale, corrupted or cross-chain journal entry is not
// promoted to an authentication result just because it was stored earlier.
func (d *DB) LoadPendingSlashVoteProof(ref PendingSlashVoteRef, rules SlashVoteRules) (*core.VerifiedSlashVoteProof, error) {
	if ref.EventID == (crypto.Hash32{}) || ref.ProofHash == (crypto.Hash32{}) {
		return nil, fmt.Errorf("slash vote store: empty proof reference")
	}
	raw, err := d.get(pendingSlashVoteKey(ref))
	if err != nil || raw == nil {
		return nil, err
	}
	if crypto.HashBytes(raw) != ref.ProofHash {
		return nil, fmt.Errorf("slash vote store: evidence content hash mismatch")
	}
	proof, err := core.DecodeSlashVoteProof(raw)
	if err != nil {
		return nil, err
	}
	verified, err := d.VerifyPendingSlashVoteProof(proof, rules)
	if err != nil {
		return nil, err
	}
	if verified.EventID() != ref.EventID {
		return nil, fmt.Errorf("slash vote store: evidence event identity mismatch")
	}
	return &verified, nil
}
