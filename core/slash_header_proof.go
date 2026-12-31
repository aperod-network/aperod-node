package core

import (
	"bytes"
	"fmt"

	"github.com/aperod/aperod/crypto"
)

// SlashHeaderContext is canonical history for header-only equivocation checks.
type SlashHeaderContext struct {
	Genesis             crypto.Hash32
	ActivationHeight    uint64
	InclusionHeight     uint64
	ParentHash          crypto.Hash32 // canonical hash at offense height - 1
	InclusionParentHash crypto.Hash32 // canonical hash at inclusion height - 1
	Committee           []crypto.ValidatorPubKey
	AuthorityFork       *ValidatorAuthorityFork
}

// VerifySlashHeaderProof detects a same-slot conflicting signature pair using
// canonical headers and committee membership. It does not validate either
// block body and therefore cannot authorize a monetary settlement.
func VerifySlashHeaderProof(p SlashBlockProof, c SlashHeaderContext) (VerifiedSlashBlockProof, error) {
	fail := func(reason string) (VerifiedSlashBlockProof, error) {
		return VerifiedSlashBlockProof{}, fmt.Errorf("slash header proof: %s", reason)
	}
	if err := p.checkShape(); err != nil {
		return VerifiedSlashBlockProof{}, err
	}
	first, second := copySlashHeader(p.First), copySlashHeader(p.Second)
	if c.Genesis == (crypto.Hash32{}) || c.ParentHash == (crypto.Hash32{}) ||
		c.InclusionParentHash == (crypto.Hash32{}) {
		return fail("trusted chain identity and canonical parents required")
	}
	if c.ActivationHeight == 0 || first.Height < c.ActivationHeight || c.InclusionHeight <= first.Height {
		return fail("offense must follow activation and precede inclusion")
	}
	if first.PrevHash != c.ParentHash {
		return fail("proposals do not extend the canonical parent")
	}
	member := false
	for _, pub := range c.Committee {
		member = member || bytes.Equal(pub, first.ValidatorPub)
	}
	if !member {
		return fail("validator absent from historical committee")
	}
	if c.AuthorityFork != nil {
		if err := c.AuthorityFork.Validate(); err != nil || c.AuthorityFork.Genesis != c.Genesis {
			return fail("invalid chain-bound historical authority fork")
		}
	}
	authority := c.AuthorityFork.Authority(first.ValidatorPub, first.Height)
	if !first.VerifySignature(authority) || !second.VerifySignature(authority) {
		return fail("both proposal signatures must authenticate historical authority")
	}
	firstHash, secondHash := first.Hash(), second.Hash()
	if bytes.Compare(firstHash[:], secondHash[:]) > 0 {
		first, second = second, first
	}
	eventID, err := SlashBlockEventID(c.Genesis, first.Height, first.ValidatorPub)
	if err != nil {
		return fail("could not derive offense identity")
	}
	return VerifiedSlashBlockProof{proof: SlashBlockProof{First: first, Second: second}, eventID: eventID,
		inclusionHeight: c.InclusionHeight, inclusionParent: c.InclusionParentHash, genesis: c.Genesis}, nil
}
