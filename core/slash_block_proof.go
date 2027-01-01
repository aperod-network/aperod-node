package core

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/aperod/aperod/crypto"
)

// SlashBlockProof carries two conflicting proposals, not finality votes.
// Authentication alone does not debit collateral or authorize a live fork.
// Bodies must be independently loaded and fully validated by the trusted caller.
type SlashBlockProof struct {
	First  BlockHeader
	Second BlockHeader
}

// SlashBlockRetention is a versioned consensus choice, not a submitter's claim.
type SlashBlockRetention uint8

const (
	// SlashBlockUntilCollateralReturn has no age expiry while corresponding
	// collateral is actually retained. Nominal unbonding maturity is not return.
	SlashBlockUntilCollateralReturn SlashBlockRetention = 1
)

// SlashBlockContext is supplied by authenticated canonical history, never the
// evidence submitter. CanonicalHash and ParentHash are persisted canonical
// identities: historical headers can have legacy index-hash representations.
type SlashBlockContext struct {
	Genesis             crypto.Hash32
	ActivationHeight    uint64
	InclusionHeight     uint64
	Retention           SlashBlockRetention
	InclusionParentHash crypto.Hash32
	CheckpointHash      crypto.Hash32
	// ValidateRetainedCollateral must authenticate corresponding, actually
	// retained collateral at this exact inclusion parent. It must reject a
	// different state version, released collateral or unavailable evidence.
	// Registry status, queue expiry and an unbound cached balance do not suffice.
	// It must be read-only; release/slash ordering belongs to canonical settlement.
	ValidateRetainedCollateral func(parentHash crypto.Hash32, parentHeight uint64, validator crypto.ValidatorPubKey, offenseHeight uint64) error
	Parent                     BlockHeader
	ParentHash                 crypto.Hash32
	CanonicalHash              crypto.Hash32
	Committee                  []crypto.ValidatorPubKey
	AuthorityFork              *ValidatorAuthorityFork
	// ValidateStateCheckpoint must authenticate the signed full-state root
	// against the independently authenticated committee and prepare an isolated
	// replay engine at the exact activation parent. ValidateCandidate must then
	// use that same engine state while replaying the canonical path to the
	// offense parent and validating each sibling branch without canonical writes.
	ValidateStateCheckpoint func(checkpointHeight uint64, checkpointHash crypto.Hash32, activationHeight uint64) error
	// ValidateCandidate must load the exact full block and fully validate it
	// against the historical parent state, including proposer schedule, round,
	// economics, witnesses and transactions, without mutating canonical state.
	// It is invoked for BOTH candidates, including the canonical one.
	ValidateCandidate func(parentHash crypto.Hash32, header BlockHeader) error
}

// VerifiedSlashBlockProof is owned authentication evidence for one inclusion
// height. It is NOT a debit receipt, replay fence, or registry mutation.
type VerifiedSlashBlockProof struct {
	proof              SlashBlockProof
	eventID            crypto.Hash32
	inclusionHeight    uint64
	inclusionParent    crypto.Hash32
	genesis            crypto.Hash32
	fullBodiesVerified bool
}

func copySlashHeader(header BlockHeader) BlockHeader {
	header.ValidatorPub = append(crypto.ValidatorPubKey(nil), header.ValidatorPub...)
	header.Signature = append([]byte(nil), header.Signature...)
	return header
}

// Evidence returns independently owned headers; callers cannot mutate the
// authenticated evidence by altering slices in either the input or the result.
func (v VerifiedSlashBlockProof) Evidence() SlashBlockProof {
	return SlashBlockProof{First: copySlashHeader(v.proof.First), Second: copySlashHeader(v.proof.Second)}
}

// EventID identifies the offense by genesis, height and validator identity.
// Different pairs, ordering or rounds at the same height cannot multiply fines.
func (v VerifiedSlashBlockProof) EventID() crypto.Hash32 { return v.eventID }

// InclusionHeight returns the canonical height that included this evidence.
func (v VerifiedSlashBlockProof) InclusionHeight() uint64 { return v.inclusionHeight }

// InclusionParentHash returns the canonical parent hash at the inclusion height.
func (v VerifiedSlashBlockProof) InclusionParentHash() crypto.Hash32 { return v.inclusionParent }

// FullBodiesVerified reports whether both signed block bodies passed the
// authenticated historical-state replay required before monetary settlement.
// Header-only equivocation evidence never sets this authorization.
func (v VerifiedSlashBlockProof) FullBodiesVerified() bool { return v.fullBodiesVerified }

// SlashBlockEventID binds one slashable offense to its chain, height and
// validator. The conflicting block pair is deliberately excluded so retries,
// ordering changes or additional equivocation candidates cannot multiply a
// monetary event.
func SlashBlockEventID(genesis crypto.Hash32, height uint64,
	validator crypto.ValidatorPubKey) (crypto.Hash32, error) {
	if genesis == (crypto.Hash32{}) || height == 0 {
		return crypto.Hash32{}, fmt.Errorf("slash block event: chain and nonzero height required")
	}
	if err := crypto.ValidateValidatorPublicKey(validator); err != nil {
		return crypto.Hash32{}, fmt.Errorf("slash block event: invalid validator identity")
	}
	var heightBytes [8]byte
	binary.BigEndian.PutUint64(heightBytes[:], height)
	return crypto.HashBytes([]byte("aperod/slash/block/v1"), genesis[:], heightBytes[:], validator), nil
}

func (p SlashBlockProof) checkShape() error {
	if len(p.First.ValidatorPub) != 32 || len(p.Second.ValidatorPub) != 32 ||
		len(p.First.Signature) != 64 || len(p.Second.Signature) != 64 {
		return fmt.Errorf("slash block proof: fixed-size validator identities and signatures required")
	}
	for _, header := range []BlockHeader{p.First, p.Second} {
		if (header.Version != 0 && header.Version != WitnessHeaderVersion) ||
			(header.Version == 0 && header.WitnessRoot != (crypto.Hash32{})) {
			return fmt.Errorf("slash block proof: unsupported header version or unsigned witness root")
		}
	}
	if p.First.Height == 0 || p.First.Height != p.Second.Height ||
		!bytes.Equal(p.First.ValidatorPub, p.Second.ValidatorPub) ||
		p.First.Round != p.Second.Round ||
		p.First.PrevHash != p.Second.PrevHash ||
		p.First.Hash() == p.Second.Hash() {
		return fmt.Errorf("slash block proof: distinct proposals from one validator in the same height, round and parent required")
	}
	return nil
}

// VerifySlashBlockProof authenticates same-height conflicting block proposals
// under an explicitly enabled, chain-bound historical context. It has no storage
// or monetary effects, and no production consensus handler calls it.
func VerifySlashBlockProof(p SlashBlockProof, c SlashBlockContext) (VerifiedSlashBlockProof, error) {
	fail := func(reason string) (VerifiedSlashBlockProof, error) {
		return VerifiedSlashBlockProof{}, fmt.Errorf("slash block proof: %s", reason)
	}
	if err := p.checkShape(); err != nil {
		return VerifiedSlashBlockProof{}, err
	}
	// Own slices before any caller callback can retain or modify them.
	p = SlashBlockProof{First: copySlashHeader(p.First), Second: copySlashHeader(p.Second)}
	first, second := p.First, p.Second
	if c.Genesis == (crypto.Hash32{}) || c.ParentHash == (crypto.Hash32{}) ||
		c.CanonicalHash == (crypto.Hash32{}) {
		return fail("trusted genesis, canonical parent and anchor hashes required")
	}
	if first.Height == 0 || first.Height != second.Height ||
		!bytes.Equal(first.ValidatorPub, second.ValidatorPub) {
		return fail("same nonzero height and validator identity required")
	}
	if c.ActivationHeight == 0 || first.Height < c.ActivationHeight ||
		c.Retention != SlashBlockUntilCollateralReturn || c.ValidateRetainedCollateral == nil ||
		c.InclusionParentHash == (crypto.Hash32{}) || c.ValidateStateCheckpoint == nil ||
		c.AuthorityFork == nil {
		return fail("explicit activation, retained collateral, historical authority fork, and authenticated replay checkpoint required")
	}
	if c.InclusionHeight <= first.Height {
		return fail("offense must precede inclusion")
	}
	if c.Parent.Height != first.Height-1 ||
		first.PrevHash != c.ParentHash || second.PrevHash != c.ParentHash {
		return fail("both proposals must extend the same canonical parent")
	}
	if c.Parent.Height == 0 && c.ParentHash != c.Genesis {
		return fail("genesis parent differs from trusted chain identity")
	}
	if err := crypto.ValidateValidatorPublicKey(first.ValidatorPub); err != nil {
		return fail("malformed validator identity")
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
		member = member || bytes.Equal(pub, first.ValidatorPub)
	}
	if !member {
		return fail("validator absent from historical committee")
	}
	if err := c.AuthorityFork.Validate(); err != nil || c.AuthorityFork.Genesis != c.Genesis {
		return fail("invalid chain-bound historical authority fork")
	}
	parentAuthority := c.AuthorityFork.Authority(c.Parent.ValidatorPub, c.Parent.Height)
	if !c.Parent.MatchesCanonicalIndexHash(c.ParentHash, parentAuthority) ||
		(c.Parent.Hash() == c.ParentHash && !c.Parent.VerifySignature(parentAuthority)) {
		return fail("parent header does not authenticate canonical parent hash")
	}
	authority := c.AuthorityFork.Authority(first.ValidatorPub, first.Height)
	if len(first.Signature) != 64 || len(second.Signature) != 64 ||
		!first.VerifySignature(authority) || !second.VerifySignature(authority) {
		return fail("both proposal signatures must authenticate historical authority")
	}
	firstHash, secondHash := first.Hash(), second.Hash()
	if firstHash == secondHash {
		return fail("distinct block proposals required")
	}
	if !first.MatchesCanonicalIndexHash(c.CanonicalHash, authority) &&
		!second.MatchesCanonicalIndexHash(c.CanonicalHash, authority) {
		return fail("neither proposal matches the canonical anchor")
	}
	if c.InclusionHeight-1 == first.Height && c.InclusionParentHash != c.CanonicalHash {
		return fail("immediate inclusion parent differs from canonical offense anchor")
	}
	if err := c.ValidateRetainedCollateral(c.InclusionParentHash, c.InclusionHeight-1,
		append(crypto.ValidatorPubKey(nil), first.ValidatorPub...), first.Height); err != nil {
		return VerifiedSlashBlockProof{}, fmt.Errorf("slash block proof: retained collateral validation failed: %w", err)
	}
	if c.ValidateCandidate == nil {
		return fail("full validation of both candidate bodies required")
	}
	if c.ActivationHeight < 2 || c.CheckpointHash == (crypto.Hash32{}) {
		return fail("activation must have a prior checkpoint height")
	}
	if err := c.ValidateStateCheckpoint(c.ActivationHeight-1, c.CheckpointHash, c.ActivationHeight); err != nil {
		return VerifiedSlashBlockProof{}, fmt.Errorf("slash block proof: replay checkpoint validation failed: %w", err)
	}
	for _, header := range []BlockHeader{first, second} {
		if err := c.ValidateCandidate(c.ParentHash, copySlashHeader(header)); err != nil {
			return VerifiedSlashBlockProof{}, fmt.Errorf("slash block proof: candidate validation failed: %w", err)
		}
	}
	if bytes.Compare(firstHash[:], secondHash[:]) > 0 {
		p.First, p.Second = p.Second, p.First
	}
	eventID, err := SlashBlockEventID(c.Genesis, first.Height, first.ValidatorPub)
	if err != nil {
		return fail("could not derive offense identity")
	}
	return VerifiedSlashBlockProof{proof: p, eventID: eventID, inclusionHeight: c.InclusionHeight,
		inclusionParent: c.InclusionParentHash, genesis: c.Genesis, fullBodiesVerified: true}, nil
}
