package core

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/aperod/aperod/crypto"
)

const (
	// SlashVoteProofVersion identifies the fixed binary proof encoding, not the
	// vote signature version. Both signatures always use chain-bound v3 votes.
	SlashVoteProofVersion byte = 1
	// SlashVoteProofSize is fixed: version, genesis, height, identity and two
	// (block hash, signature) records. Decoding never allocates from wire counts.
	SlashVoteProofSize = 1 + 32 + 8 + 32 + 2*(32+64)
	// SlashVoteProofWindow bounds delayed evidence for the future fork. This is
	// shorter than both existing unbonding periods; changing it is consensus.
	SlashVoteProofWindow uint64 = 2048
)

// SlashVoteProof proves finality-vote equivocation, NOT merely two proposals.
// An invalid candidate block or two block-header signatures cannot by
// themselves authorize this proof. This format is not an active transaction.
type SlashVoteProof struct {
	Genesis    crypto.Hash32
	Height     uint64
	Validator  [32]byte
	BlockHash1 crypto.Hash32
	Signature1 [64]byte
	BlockHash2 crypto.Hash32
	Signature2 [64]byte
}

func (p SlashVoteProof) checkShape() error {
	if p.Genesis == (crypto.Hash32{}) || p.Height == 0 ||
		p.BlockHash1 == (crypto.Hash32{}) || p.BlockHash2 == (crypto.Hash32{}) ||
		p.BlockHash1 == p.BlockHash2 {
		return fmt.Errorf("slash vote proof: nonzero chain/height and distinct block hashes required")
	}
	return crypto.ValidateValidatorPublicKey(p.Validator[:])
}

func (p SlashVoteProof) canonical() SlashVoteProof {
	if bytes.Compare(p.BlockHash1[:], p.BlockHash2[:]) > 0 {
		p.BlockHash1, p.BlockHash2 = p.BlockHash2, p.BlockHash1
		p.Signature1, p.Signature2 = p.Signature2, p.Signature1
	}
	return p
}

// MarshalBinary produces the unique encoding, with votes ordered by block hash.
// It does not authorize the signatures or mutate the caller's proof.
func (p SlashVoteProof) MarshalBinary() ([]byte, error) {
	if err := p.checkShape(); err != nil {
		return nil, err
	}
	p = p.canonical()
	out := make([]byte, SlashVoteProofSize)
	out[0] = SlashVoteProofVersion
	copy(out[1:33], p.Genesis[:])
	binary.BigEndian.PutUint64(out[33:41], p.Height)
	copy(out[41:73], p.Validator[:])
	copy(out[73:105], p.BlockHash1[:])
	copy(out[105:169], p.Signature1[:])
	copy(out[169:201], p.BlockHash2[:])
	copy(out[201:265], p.Signature2[:])
	return out, nil
}

// DecodeSlashVoteProof accepts exactly one canonical, fixed-size encoding.
// Signature validation requires a separately trusted historical context below.
func DecodeSlashVoteProof(encoded []byte) (SlashVoteProof, error) {
	if len(encoded) != SlashVoteProofSize || encoded[0] != SlashVoteProofVersion {
		return SlashVoteProof{}, fmt.Errorf("slash vote proof: unsupported size/version")
	}
	var p SlashVoteProof
	copy(p.Genesis[:], encoded[1:33])
	p.Height = binary.BigEndian.Uint64(encoded[33:41])
	copy(p.Validator[:], encoded[41:73])
	copy(p.BlockHash1[:], encoded[73:105])
	copy(p.Signature1[:], encoded[105:169])
	copy(p.BlockHash2[:], encoded[169:201])
	copy(p.Signature2[:], encoded[201:265])
	if err := p.checkShape(); err != nil {
		return SlashVoteProof{}, err
	}
	if bytes.Compare(p.BlockHash1[:], p.BlockHash2[:]) >= 0 {
		return SlashVoteProof{}, fmt.Errorf("slash vote proof: noncanonical vote order")
	}
	return p, nil
}

// SlashVoteContext must come from validated canonical history, not the proof
// submitter, a live mutable registry, or an unauthenticated remote response.
// This library does not discover or attest the history/committee on its own.
type SlashVoteContext struct {
	Genesis          crypto.Hash32
	ActivationHeight uint64
	InclusionHeight  uint64
	CanonicalHeader  BlockHeader
	Committee        []crypto.ValidatorPubKey
	AuthorityFork    *ValidatorAuthorityFork
}

// VerifiedSlashVoteProof is an immutable authentication result for one
// inclusion height. It is neither a debit nor a durable replay receipt.
type VerifiedSlashVoteProof struct {
	proof           SlashVoteProof
	eventID         crypto.Hash32
	inclusionHeight uint64
}

// EventID binds one chain, collateral identity and offense height, not one pair
// of hashes. A swapped pair or third conflicting vote cannot create a new ID.
func (v VerifiedSlashVoteProof) EventID() crypto.Hash32 { return v.eventID }

// Evidence returns an owned value copy with no aliased public keys/signatures.
func (v VerifiedSlashVoteProof) Evidence() SlashVoteProof { return v.proof }

// InclusionHeight is the only height for which this authentication was checked.
func (v VerifiedSlashVoteProof) InclusionHeight() uint64 { return v.inclusionHeight }

// VerifySlashVoteProof verifies future chain-bound vote evidence against an
// explicitly trusted canonical context. It has no registry or storage effects.
// Production engines still reject v3 votes and do not call this function.
func VerifySlashVoteProof(p SlashVoteProof, c SlashVoteContext) (VerifiedSlashVoteProof, error) {
	fail := func(message string) (VerifiedSlashVoteProof, error) {
		return VerifiedSlashVoteProof{}, fmt.Errorf("slash vote proof: %s", message)
	}
	if err := p.checkShape(); err != nil {
		return VerifiedSlashVoteProof{}, err
	}
	if c.Genesis == (crypto.Hash32{}) || p.Genesis != c.Genesis {
		return fail("wrong trusted genesis")
	}
	if c.ActivationHeight == 0 || p.Height < c.ActivationHeight {
		return fail("before explicit chain-bound vote activation")
	}
	if c.InclusionHeight <= p.Height || c.InclusionHeight-p.Height > SlashVoteProofWindow {
		return fail("offense outside evidence window")
	}
	if c.CanonicalHeader.Height != p.Height {
		return fail("canonical anchor height mismatch")
	}
	anchor := c.CanonicalHeader.Hash()
	if anchor != p.BlockHash1 && anchor != p.BlockHash2 {
		return fail("neither vote names the canonical anchor")
	}
	if len(c.Committee) == 0 || len(c.Committee) > 512 {
		return fail("invalid historical committee size")
	}
	member := false
	for i, pub := range c.Committee {
		if err := crypto.ValidateValidatorPublicKey(pub); err != nil {
			return fail("malformed historical committee member")
		}
		if i > 0 && bytes.Compare(c.Committee[i-1], pub) >= 0 {
			return fail("historical committee must be sorted and unique")
		}
		if bytes.Equal(pub, p.Validator[:]) {
			member = true
		}
	}
	if !member {
		return fail("validator absent from historical committee")
	}
	if c.AuthorityFork != nil {
		if err := c.AuthorityFork.Validate(); err != nil {
			return fail("invalid historical authority fork")
		}
		if c.AuthorityFork.Genesis != c.Genesis {
			return fail("authority fork belongs to another chain")
		}
	}
	authority := c.AuthorityFork.Authority(p.Validator[:], p.Height)
	if err := crypto.VerifyChainBoundFinalityVote(p.Genesis, p.Height, p.BlockHash1, authority, p.Signature1[:]); err != nil {
		return VerifiedSlashVoteProof{}, fmt.Errorf("slash vote proof: first vote: %w", err)
	}
	if err := crypto.VerifyChainBoundFinalityVote(p.Genesis, p.Height, p.BlockHash2, authority, p.Signature2[:]); err != nil {
		return VerifiedSlashVoteProof{}, fmt.Errorf("slash vote proof: second vote: %w", err)
	}
	var height [8]byte
	binary.BigEndian.PutUint64(height[:], p.Height)
	eventID := crypto.HashBytes([]byte("aperod/slash/finality-vote/v1"), p.Genesis[:], height[:], p.Validator[:])
	return VerifiedSlashVoteProof{proof: p.canonical(), eventID: eventID, inclusionHeight: c.InclusionHeight}, nil
}
