package consensus

import (
	"fmt"
	"sync"

	"github.com/aperod/aperod/crypto"
)

// doubleSignConflict holds the signatures and hashes shared by a detector
// observation and evidence produced after two conflicting blocks were accepted.
type doubleSignConflict struct {
	Height     uint64
	Round1     uint32
	Validator  crypto.ValidatorPubKey
	ParentHash crypto.Hash32
	Hash1      crypto.Hash32
	Sig1       []byte
	Round2     uint32
	Hash2      crypto.Hash32
	Sig2       []byte
}

// DoubleSignEvidence records a conflict between accepted blocks. It is not
// produced for an unvalidated incoming candidate. Keep these fields directly
// on the exported type so existing struct literals remain source-compatible.
type DoubleSignEvidence struct {
	Height    uint64
	Round1    uint32
	Validator crypto.ValidatorPubKey
	Hash1     crypto.Hash32
	Sig1      []byte
	Round2    uint32
	Hash2     crypto.Hash32
	Sig2      []byte
}

// doubleSignCandidate is only a locally observed signature conflict. The
// incoming block has not passed full branch validation, so this is not
// slashable evidence and must never authorize a penalty.
type doubleSignCandidate struct {
	Height     uint64
	Round1     uint32
	Validator  crypto.ValidatorPubKey
	ParentHash crypto.Hash32
	Hash1      crypto.Hash32
	Sig1       []byte
	Round2     uint32
	Hash2      crypto.Hash32
	Sig2       []byte
}

// evidenceKey uniquely identifies a validator's proposal slot at one height,
// round, and parent. Conflicts from a different round or parent are separate.
type evidenceKey struct {
	height     uint64
	round      uint32
	parentHash crypto.Hash32
	pubHex     string
}

// slashingDetector detects double-signing by a validator at a height.
type slashingDetector struct {
	mu   sync.Mutex
	seen map[evidenceKey]signedSlot // first accepted block per proposal slot
}

type signedSlot struct {
	hash  crypto.Hash32
	sig   []byte
	round uint32
}

func newSlashingDetector() *slashingDetector {
	return &slashingDetector{seen: make(map[evidenceKey]signedSlot)}
}

// DetectDoubleSign checks a candidate against accepted blocks without
// recording it. Call this before expensive stateful validation to reject a
// conflicting signature early. The result is only an unverified candidate,
// never slashable evidence: the block has not passed branch validation.
func (sd *slashingDetector) DetectDoubleSign(height uint64, round uint32, parentHash crypto.Hash32, pub crypto.ValidatorPubKey, hash crypto.Hash32, sig []byte) *doubleSignCandidate {
	key := evidenceKey{height: height, round: round, parentHash: parentHash, pubHex: pub.ID()}
	sd.mu.Lock()
	defer sd.mu.Unlock()

	prev, exists := sd.seen[key]
	if !exists || prev.hash == hash {
		return nil
	}
	return doubleSignCandidateFor(height, round, parentHash, pub, hash, sig, prev)
}

// RecordAcceptedBlock stores a block only after all consensus checks and the
// canonical durable commit succeed. It returns evidence if an unexpected
// conflicting accepted record already exists; callers must fail closed.
func (sd *slashingDetector) RecordAcceptedBlock(height uint64, round uint32, parentHash crypto.Hash32, pub crypto.ValidatorPubKey, hash crypto.Hash32, sig []byte) *DoubleSignEvidence {
	key := evidenceKey{height: height, round: round, parentHash: parentHash, pubHex: pub.ID()}
	sd.mu.Lock()
	defer sd.mu.Unlock()

	prev, exists := sd.seen[key]
	if exists {
		if prev.hash == hash {
			return nil
		}
		return doubleSignEvidenceFor(height, round, parentHash, pub, hash, sig, prev)
	}
	sd.seen[key] = signedSlot{hash: hash, sig: append([]byte(nil), sig...), round: round}
	// Keep a bounded history of accepted slots for delayed equivocation checks.
	if height > 2048 {
		pruneBelow := height - 2048
		for k := range sd.seen {
			if k.height < pruneBelow {
				delete(sd.seen, k)
			}
		}
	}
	return nil
}

func doubleSignConflictFor(height uint64, round uint32, parentHash crypto.Hash32, pub crypto.ValidatorPubKey, hash crypto.Hash32, sig []byte, prev signedSlot) doubleSignConflict {
	return doubleSignConflict{
		Height:     height,
		Round1:     prev.round,
		Validator:  pub,
		ParentHash: parentHash,
		Hash1:      prev.hash,
		Sig1:       append([]byte(nil), prev.sig...),
		Round2:     round,
		Hash2:      hash,
		Sig2:       append([]byte(nil), sig...),
	}
}

func doubleSignCandidateFor(height uint64, round uint32, parentHash crypto.Hash32, pub crypto.ValidatorPubKey, hash crypto.Hash32, sig []byte, prev signedSlot) *doubleSignCandidate {
	conflict := doubleSignConflictFor(height, round, parentHash, pub, hash, sig, prev)
	return &doubleSignCandidate{
		Height: conflict.Height, Round1: conflict.Round1, Validator: conflict.Validator,
		ParentHash: conflict.ParentHash, Hash1: conflict.Hash1, Sig1: conflict.Sig1,
		Round2: conflict.Round2, Hash2: conflict.Hash2, Sig2: conflict.Sig2,
	}
}

func doubleSignEvidenceFor(height uint64, round uint32, parentHash crypto.Hash32, pub crypto.ValidatorPubKey, hash crypto.Hash32, sig []byte, prev signedSlot) *DoubleSignEvidence {
	conflict := doubleSignConflictFor(height, round, parentHash, pub, hash, sig, prev)
	return &DoubleSignEvidence{
		Height: conflict.Height, Round1: conflict.Round1, Validator: conflict.Validator,
		Hash1: conflict.Hash1, Sig1: conflict.Sig1,
		Round2: conflict.Round2, Hash2: conflict.Hash2, Sig2: conflict.Sig2,
	}
}

// PruneBelow removes all slashing evidence records for heights strictly below
// the given height.  Call this periodically (e.g. once per epoch) to bound
// memory usage when the seen map is not pruned by CheckBlock alone.
func (sd *slashingDetector) PruneBelow(height uint64) {
	sd.mu.Lock()
	defer sd.mu.Unlock()
	for k := range sd.seen {
		if k.height < height {
			delete(sd.seen, k)
		}
	}
}

// String returns a human-readable description of the evidence.
func (e *DoubleSignEvidence) String() string {
	return fmt.Sprintf(
		"DOUBLE-SIGN evidence validator=%s height=%d round=%d hash1=%x hash2=%x",
		e.Validator.ID(), e.Height, e.Round1, e.Hash1[:6], e.Hash2[:6],
	)
}

func (c *doubleSignCandidate) String() string {
	return fmt.Sprintf(
		"unverified signed-block conflict validator=%s height=%d round=%d parent=%x hash1=%x hash2=%x",
		c.Validator.ID(), c.Height, c.Round1, c.ParentHash[:6], c.Hash1[:6], c.Hash2[:6],
	)
}
