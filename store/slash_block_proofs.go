package store

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"

	"github.com/syndtr/goleveldb/leveldb"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

const pendingSlashBlockPrefix = "consensus/pending-slash-block/v1/"

// PendingSlashBlockRef identifies immutable evidence, never a monetary receipt.
// A future canonical debit must fence EventID, not ProofHash, exactly once.
type PendingSlashBlockRef struct {
	EventID   crypto.Hash32
	ProofHash crypto.Hash32
}

func pendingSlashBlockKey(ref PendingSlashBlockRef) []byte {
	key := make([]byte, len(pendingSlashBlockPrefix)+64)
	copy(key, pendingSlashBlockPrefix)
	copy(key[len(pendingSlashBlockPrefix):], ref.EventID[:])
	copy(key[len(pendingSlashBlockPrefix)+32:], ref.ProofHash[:])
	return key
}

// SlashBlockRules are trusted, future fork rules. No production engine enables
// these rules or treats the resulting authentication as a monetary receipt.
type SlashBlockRules struct {
	Genesis          crypto.Hash32
	ActivationHeight uint64
	Retention        core.SlashBlockRetention
	AuthorityFork    *core.ValidatorAuthorityFork
	// ValidateRetainedCollateral must use authenticated, immutable collateral
	// state at the supplied canonical tip, never an independently advancing
	// live registry. Missing/stale state or actual return must fail closed.
	ValidateRetainedCollateral func(parentHash crypto.Hash32, parentHeight uint64, validator crypto.ValidatorPubKey, offenseHeight uint64) error
	// AuthenticateStateCheckpoint verifies the signed certificate and every
	// complete state payload at activationHeight-1, then returns that exact
	// checkpoint for isolated restore.
	AuthenticateStateCheckpoint func(checkpointHeight uint64, checkpointHash crypto.Hash32, activationHeight uint64) (core.SlashStateCheckpoint, error)
	// OpenSlashReplay restores that authenticated checkpoint into a disposable
	// state. The returned session must replay canonical blocks and fork the exact
	// offense parent for both candidates without writing to the live database.
	OpenSlashReplay SlashReplayOpen
}

// VerifyPendingSlashBlockProof pins the parent, anchor, committee, tip and both
// bodies to one LevelDB snapshot. Missing or pruned history fails closed.
// The result authenticates evidence only: no registry, UTXO, burn or replay
// fence is changed. The full historical-state validation callback is mandatory.
func (d *DB) VerifyPendingSlashBlockProof(proof core.SlashBlockProof, rules SlashBlockRules) (core.VerifiedSlashBlockProof, error) {
	var empty core.VerifiedSlashBlockProof
	if d == nil || d.db == nil {
		return empty, fmt.Errorf("slash block store: database is unavailable")
	}
	if rules.Genesis == (crypto.Hash32{}) || rules.ActivationHeight < 2 ||
		rules.Retention != core.SlashBlockUntilCollateralReturn ||
		rules.ValidateRetainedCollateral == nil || rules.AuthenticateStateCheckpoint == nil ||
		rules.OpenSlashReplay == nil || rules.AuthorityFork == nil {
		return empty, fmt.Errorf("slash block store: explicit chain, activation, retained collateral, authenticated checkpoint, isolated replay, and authority fork required")
	}
	if proof.First.Height == 0 || proof.First.Height != proof.Second.Height {
		return empty, fmt.Errorf("slash block store: same nonzero offense height required")
	}
	snapshot, err := d.db.GetSnapshot()
	if err != nil {
		return empty, err
	}
	defer snapshot.Release()
	get := func(key []byte) ([]byte, error) { return snapshot.Get(key, nil) }
	readHash := func(height uint64) (crypto.Hash32, error) {
		raw, err := get(heightKey(height))
		var hash crypto.Hash32
		if err != nil || len(raw) != len(hash) {
			return hash, fmt.Errorf("slash block store: missing or malformed canonical hash at %d: %v", height, err)
		}
		copy(hash[:], raw)
		return hash, nil
	}
	genesis, err := readHash(0)
	if err != nil || genesis != rules.Genesis {
		return empty, fmt.Errorf("slash block store: canonical genesis pin mismatch: %v", err)
	}
	tipHeightBytes, err := get(append(append([]byte(nil), prefixMeta...), []byte("tip/height")...))
	if err != nil || len(tipHeightBytes) != 8 {
		return empty, fmt.Errorf("slash block store: missing or malformed tip height: %v", err)
	}
	tipHeight := binary.LittleEndian.Uint64(tipHeightBytes)
	if tipHeight == math.MaxUint64 || proof.First.Height > tipHeight {
		return empty, fmt.Errorf("slash block store: no canonical inclusion height for offense")
	}
	tipIndex, err := readHash(tipHeight)
	if err != nil {
		return empty, err
	}
	tipHash, err := get(append(append([]byte(nil), prefixMeta...), []byte("tip/hash")...))
	if err != nil || !bytes.Equal(tipHash, tipIndex[:]) {
		return empty, fmt.Errorf("slash block store: tip differs from canonical height index: %v", err)
	}
	parentHash, err := readHash(proof.First.Height - 1)
	if err != nil {
		return empty, err
	}
	checkpointHash, err := readHash(rules.ActivationHeight - 1)
	if err != nil {
		return empty, err
	}
	anchorHash, err := readHash(proof.First.Height)
	if err != nil {
		return empty, err
	}
	evidenceID, err := core.SlashBlockEventID(rules.Genesis, proof.First.Height, proof.First.ValidatorPub)
	if err != nil {
		return empty, fmt.Errorf("slash block store: derive offense identity: %w", err)
	}
	readBody := func(hash crypto.Hash32) (core.Block, error) {
		var block core.Block
		raw, err := get(append(append([]byte(nil), prefixBlock...), hash[:]...))
		if err != nil {
			return block, fmt.Errorf("slash block store: missing block body: %w", err)
		}
		if err := json.Unmarshal(raw, &block); err != nil {
			return block, fmt.Errorf("slash block store: malformed block body: %w", err)
		}
		return block, nil
	}
	readCandidateBody := func(header core.BlockHeader, hash crypto.Hash32) (core.Block, error) {
		authority := rules.AuthorityFork.Authority(header.ValidatorPub, header.Height)
		if header.MatchesCanonicalIndexHash(anchorHash, authority) {
			return readBody(anchorHash)
		}
		raw, err := get(append(append([]byte(nil), prefixBlock...), hash[:]...))
		if err == nil {
			var block core.Block
			if err := json.Unmarshal(raw, &block); err != nil {
				return block, fmt.Errorf("slash block store: malformed candidate block body: %w", err)
			}
			return block, nil
		}
		if err != leveldb.ErrNotFound {
			return core.Block{}, fmt.Errorf("slash block store: read candidate block body: %w", err)
		}
		return readCanonicalSlashBranchBody(snapshot, evidenceID, hash)
	}
	parent, err := readBody(parentHash)
	if err != nil {
		return empty, err
	}
	loadCanonicalReplayBlock := func(height uint64) (slashCanonicalReplayBlock, error) {
		var replayBlock slashCanonicalReplayBlock
		var readErr error
		replayBlock.hash, readErr = readHash(height)
		if readErr != nil {
			return replayBlock, readErr
		}
		replayBlock.block, readErr = readBody(replayBlock.hash)
		if readErr != nil {
			return slashCanonicalReplayBlock{}, readErr
		}
		replayBlock.parentHash, readErr = readHash(height - 1)
		if readErr != nil {
			return slashCanonicalReplayBlock{}, readErr
		}
		return replayBlock, nil
	}
	epoch := proof.First.Height / core.EpochLength
	rawCommittee, err := get(finalityCommitteeKey(epoch))
	if err != nil {
		return empty, fmt.Errorf("slash block store: missing historical committee: %w", err)
	}
	var committee FinalityCommitteeSnapshot
	if err := json.Unmarshal(rawCommittee, &committee); err != nil {
		return empty, fmt.Errorf("slash block store: malformed historical committee: %w", err)
	}
	if err := validateFinalityCommitteeSnapshot(committee, epoch); err != nil {
		return empty, err
	}
	replayAttempted := false
	var authenticatedCheckpoint *core.SlashStateCheckpoint
	return core.VerifySlashBlockProof(proof, core.SlashBlockContext{
		Genesis: rules.Genesis, ActivationHeight: rules.ActivationHeight,
		InclusionHeight: tipHeight + 1, InclusionParentHash: tipIndex,
		Retention: rules.Retention, CheckpointHash: checkpointHash,
		ValidateRetainedCollateral: rules.ValidateRetainedCollateral,
		Parent:                     parent.Header, ParentHash: parentHash, CanonicalHash: anchorHash,
		Committee: committee.Validators, AuthorityFork: rules.AuthorityFork,
		ValidateStateCheckpoint: func(checkpointHeight uint64, gotCheckpointHash crypto.Hash32, activationHeight uint64) error {
			if checkpointHeight != rules.ActivationHeight-1 ||
				gotCheckpointHash != checkpointHash || activationHeight != rules.ActivationHeight {
				return fmt.Errorf("slash block store: replay checkpoint boundary differs from canonical activation parent")
			}
			checkpoint, err := rules.AuthenticateStateCheckpoint(checkpointHeight, checkpointHash, activationHeight)
			if err != nil {
				return err
			}
			stateRoot, rootErr := core.ComputeSlashStateRoot(checkpoint.Sections)
			if checkpoint.Version != core.SlashStateCheckpointVersion ||
				checkpoint.Genesis != rules.Genesis || checkpoint.ActivationHeight != activationHeight ||
				checkpoint.Height != checkpointHeight || checkpoint.BlockHash != checkpointHash ||
				checkpoint.StateRoot == (crypto.Hash32{}) || rootErr != nil || stateRoot != checkpoint.StateRoot {
				return fmt.Errorf("slash block store: authenticated checkpoint differs from canonical replay boundary")
			}
			authenticatedCheckpoint = &checkpoint
			return nil
		},
		ValidateCandidate: func(expectedParent crypto.Hash32, header core.BlockHeader) error {
			if expectedParent != parentHash {
				return fmt.Errorf("slash block store: candidate parent differs from pinned canonical parent")
			}
			hash := header.Hash()
			candidate, err := readCandidateBody(header, hash)
			if err != nil {
				return err
			}
			authority := rules.AuthorityFork.Authority(header.ValidatorPub, header.Height)
			if candidate.Header.Hash() != header.Hash() ||
				candidate.Header.Version != header.Version || candidate.Header.WitnessRoot != header.WitnessRoot ||
				!bytes.Equal(candidate.Header.Signature, header.Signature) {
				return fmt.Errorf("slash block store: candidate body differs from authenticated header")
			}
			if err := candidate.Validate(authority); err != nil {
				return fmt.Errorf("slash block store: invalid candidate body: %w", err)
			}
			if replayAttempted {
				return nil
			}
			replayAttempted = true
			first, err := readCandidateBody(proof.First, proof.First.Hash())
			if err != nil {
				return err
			}
			second, err := readCandidateBody(proof.Second, proof.Second.Hash())
			if err != nil {
				return err
			}
			if authenticatedCheckpoint == nil {
				return fmt.Errorf("slash block store: authenticated replay checkpoint unavailable")
			}
			d.slashReplayMu.Lock()
			defer d.slashReplayMu.Unlock()
			return replaySlashBranches(
				*authenticatedCheckpoint, proof.First.Height, parentHash,
				rules.AuthorityFork, loadCanonicalReplayBlock,
				[2]core.Block{first, second}, rules.OpenSlashReplay,
			)
		},
	})
}

// SavePendingSlashBlockProof authenticates then fsyncs content-addressed evidence.
// Concurrent duplicate stores write identical bytes. This journal is not an
// inclusion guarantee: the historical context is always rechecked when loaded.
func (d *DB) SavePendingSlashBlockProof(proof core.SlashBlockProof, rules SlashBlockRules) (PendingSlashBlockRef, error) {
	verified, err := d.VerifyPendingSlashBlockProof(proof, rules)
	if err != nil {
		return PendingSlashBlockRef{}, err
	}
	raw, err := verified.Evidence().MarshalBinary()
	if err != nil {
		return PendingSlashBlockRef{}, err
	}
	ref := PendingSlashBlockRef{EventID: verified.EventID(), ProofHash: crypto.HashBytes(raw)}
	key := pendingSlashBlockKey(ref)
	prior, err := d.get(key)
	if err != nil {
		return PendingSlashBlockRef{}, err
	}
	if prior != nil && !bytes.Equal(prior, raw) {
		return PendingSlashBlockRef{}, fmt.Errorf("slash block store: immutable evidence content mismatch")
	}
	if err := d.putSync(key, raw); err != nil {
		return PendingSlashBlockRef{}, err
	}
	return ref, nil
}

// LoadPendingSlashBlockProof rechecks the content address and the current
// canonical context; a journal record alone never authenticates evidence.
func (d *DB) LoadPendingSlashBlockProof(ref PendingSlashBlockRef, rules SlashBlockRules) (*core.VerifiedSlashBlockProof, error) {
	if ref.EventID == (crypto.Hash32{}) || ref.ProofHash == (crypto.Hash32{}) {
		return nil, fmt.Errorf("slash block store: empty proof reference")
	}
	raw, err := d.get(pendingSlashBlockKey(ref))
	if err != nil || raw == nil {
		return nil, err
	}
	if len(raw) != core.SlashBlockProofSize || crypto.HashBytes(raw) != ref.ProofHash {
		return nil, fmt.Errorf("slash block store: evidence content hash mismatch")
	}
	proof, err := core.DecodeSlashBlockProof(raw)
	if err != nil {
		return nil, err
	}
	verified, err := d.VerifyPendingSlashBlockProof(proof, rules)
	if err != nil {
		return nil, err
	}
	if verified.EventID() != ref.EventID {
		return nil, fmt.Errorf("slash block store: evidence event identity mismatch")
	}
	return &verified, nil
}
