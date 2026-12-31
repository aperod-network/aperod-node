package core

import (
	"bytes"
	"fmt"
	"reflect"
	"testing"

	"github.com/aperod/aperod/crypto"
)

// These are verifier-boundary unit fixtures, not funded branch-validation or
// monetary integration proofs. Production must supply historical state replay.
func slashBlockFixture(t *testing.T) (crypto.ValidatorPrivKey, SlashBlockProof, SlashBlockContext) {
	t.Helper()
	private, public, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	parent := BlockHeader{
		Height: 99, PrevHash: crypto.HashStr("earlier-parent"),
		MerkleRoot: MerkleRoot(nil), Timestamp: 1000, Round: 99, ValidatorPub: public,
	}
	if err := parent.Sign(private); err != nil {
		t.Fatal(err)
	}
	first := BlockHeader{
		Height: 100, PrevHash: parent.Hash(), MerkleRoot: MerkleRoot(nil),
		Timestamp: 2000, Round: 100, ValidatorPub: public,
	}
	second := copySlashHeader(first)
	second.Timestamp++
	for _, header := range []*BlockHeader{&first, &second} {
		if err := header.Sign(private); err != nil {
			t.Fatal(err)
		}
	}
	p := SlashBlockProof{First: first, Second: second}
	replacement, replacementPub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	genesis := crypto.HashStr("unit-genesis")
	authorityFork := &ValidatorAuthorityFork{
		Version: 1, Genesis: genesis, Height: 200,
		Parent:   crypto.HashStr("authority-parent"),
		Identity: public, Replacement: replacementPub,
		RegistrySHA256: crypto.HashStr("authority-registry"),
	}
	authorityFork.Possession = authoritySign(t, replacement, authorityFork.Message())
	c := SlashBlockContext{
		Genesis: genesis, ActivationHeight: 100,
		InclusionHeight: 101, Retention: SlashBlockUntilCollateralReturn, Parent: parent,
		InclusionParentHash: first.Hash(),
		CheckpointHash:      crypto.HashStr("unit-checkpoint"),
		AuthorityFork:       authorityFork,
		// Unit boundary control only: funded retention and monetary settlement
		// must be independently authenticated by the integration caller.
		ValidateRetainedCollateral: func(hash crypto.Hash32, height uint64, validator crypto.ValidatorPubKey, offense uint64) error {
			if hash == (crypto.Hash32{}) || height < 100 || offense != 100 || !bytes.Equal(validator, public) {
				return fmt.Errorf("wrong collateral context")
			}
			return nil
		},
		ParentHash: parent.Hash(), CanonicalHash: first.Hash(),
		Committee: []crypto.ValidatorPubKey{public},
		ValidateStateCheckpoint: func(height uint64, hash crypto.Hash32, activation uint64) error {
			if height != 99 || hash != crypto.HashStr("unit-checkpoint") || activation != 100 {
				return fmt.Errorf("wrong replay checkpoint")
			}
			return nil
		},
		ValidateCandidate: func(parentHash crypto.Hash32, header BlockHeader) error {
			if parentHash != parent.Hash() || header.PrevHash != parentHash {
				return fmt.Errorf("wrong historical parent")
			}
			return (&Block{Header: header}).Validate()
		},
	}
	if _, err := VerifySlashBlockProof(p, c); err != nil {
		t.Fatalf("signed control failed: %v", err)
	}
	return private, p, c
}

func TestSlashBlockProofIdentityOrderingAndOwnership(t *testing.T) {
	private, p, c := slashBlockFixture(t)
	verified, err := VerifySlashBlockProof(p, c)
	if err != nil {
		t.Fatal(err)
	}
	if verified.EventID() == (crypto.Hash32{}) || verified.InclusionHeight() != c.InclusionHeight {
		t.Fatal("missing offense identity or inclusion binding")
	}
	if !verified.FullBodiesVerified() {
		t.Fatal("full historical candidate validation was not recorded")
	}
	want := verified.Evidence()
	firstHash, secondHash := want.First.Hash(), want.Second.Hash()
	if bytes.Compare(firstHash[:], secondHash[:]) >= 0 {
		t.Fatal("proof is not ordered by hash")
	}
	swapped, err := VerifySlashBlockProof(SlashBlockProof{First: p.Second, Second: p.First}, c)
	if err != nil || swapped.EventID() != verified.EventID() ||
		!reflect.DeepEqual(swapped.Evidence(), want) {
		t.Fatalf("swapped pair changed identity or canonical evidence: %v", err)
	}
	third := copySlashHeader(p.Second)
	third.Timestamp++
	if err := third.Sign(private); err != nil {
		t.Fatal(err)
	}
	otherPair, err := VerifySlashBlockProof(SlashBlockProof{First: p.First, Second: third}, c)
	if err != nil || otherPair.EventID() != verified.EventID() {
		t.Fatalf("third proposal changed once-only offense identity: %v", err)
	}
	p.First.Signature[0] ^= 1
	p.Second.ValidatorPub[0] ^= 1
	exposed := verified.Evidence()
	exposed.First.Signature[0] ^= 1
	exposed.Second.ValidatorPub[0] ^= 1
	if !reflect.DeepEqual(verified.Evidence(), want) {
		t.Fatal("authenticated evidence aliases caller memory")
	}
}

func TestSlashBlockProofRequiresAuthenticatedReplayCheckpoint(t *testing.T) {
	_, proof, context := slashBlockFixture(t)
	context.ValidateStateCheckpoint = nil
	if _, err := VerifySlashBlockProof(proof, context); err == nil {
		t.Fatal("slash proof accepted without a checkpoint-restoration callback")
	}
}

func TestSlashBlockProofRequiresTrustedHistoryAndPolicy(t *testing.T) {
	tests := []struct {
		name   string
		change func(*SlashBlockProof, *SlashBlockContext)
	}{
		{"no-genesis", func(_ *SlashBlockProof, c *SlashBlockContext) { c.Genesis = crypto.Hash32{} }},
		{"disabled", func(_ *SlashBlockProof, c *SlashBlockContext) { c.ActivationHeight = 0 }},
		{"pre-activation", func(_ *SlashBlockProof, c *SlashBlockContext) { c.ActivationHeight++ }},
		{"no-retention", func(_ *SlashBlockProof, c *SlashBlockContext) { c.Retention = 0 }},
		{"unknown-retention", func(_ *SlashBlockProof, c *SlashBlockContext) { c.Retention = 2 }},
		{"no-retention-validator", func(_ *SlashBlockProof, c *SlashBlockContext) { c.ValidateRetainedCollateral = nil }},
		{"no-inclusion-parent", func(_ *SlashBlockProof, c *SlashBlockContext) { c.InclusionParentHash = crypto.Hash32{} }},
		{"no-authority-fork", func(_ *SlashBlockProof, c *SlashBlockContext) { c.AuthorityFork = nil }},
		{"wrong-immediate-inclusion-parent", func(_ *SlashBlockProof, c *SlashBlockContext) { c.InclusionParentHash[0] ^= 1 }},
		{"same-height", func(_ *SlashBlockProof, c *SlashBlockContext) { c.InclusionHeight = 100 }},
		{"future-height", func(_ *SlashBlockProof, c *SlashBlockContext) { c.InclusionHeight = 99 }},
		{"returned-collateral", func(_ *SlashBlockProof, c *SlashBlockContext) {
			c.ValidateRetainedCollateral = func(crypto.Hash32, uint64, crypto.ValidatorPubKey, uint64) error {
				return fmt.Errorf("collateral already returned")
			}
		}},
		{"wrong-parent-height", func(_ *SlashBlockProof, c *SlashBlockContext) { c.Parent.Height-- }},
		{"wrong-parent-hash", func(_ *SlashBlockProof, c *SlashBlockContext) { c.ParentHash[0] ^= 1 }},
		{"tampered-parent", func(_ *SlashBlockProof, c *SlashBlockContext) { c.Parent.Timestamp++ }},
		{"no-anchor", func(_ *SlashBlockProof, c *SlashBlockContext) { c.CanonicalHash = crypto.Hash32{} }},
		{"unrelated-anchor", func(_ *SlashBlockProof, c *SlashBlockContext) { c.CanonicalHash[0] ^= 1 }},
		{"no-committee", func(_ *SlashBlockProof, c *SlashBlockContext) { c.Committee = nil }},
		{"duplicate-committee", func(_ *SlashBlockProof, c *SlashBlockContext) {
			c.Committee = append(c.Committee, c.Committee[0])
		}},
		{"malformed-committee", func(_ *SlashBlockProof, c *SlashBlockContext) {
			c.Committee = []crypto.ValidatorPubKey{make([]byte, 31)}
		}},
		{"oversized-committee", func(_ *SlashBlockProof, c *SlashBlockContext) {
			c.Committee = make([]crypto.ValidatorPubKey, 513)
		}},
		{"no-full-validator", func(_ *SlashBlockProof, c *SlashBlockContext) { c.ValidateCandidate = nil }},
		{"same-proposal", func(p *SlashBlockProof, _ *SlashBlockContext) { p.Second = copySlashHeader(p.First) }},
		{"different-height", func(p *SlashBlockProof, _ *SlashBlockContext) { p.Second.Height++ }},
		{"different-round", func(p *SlashBlockProof, _ *SlashBlockContext) { p.Second.Round++ }},
		{"different-parent", func(p *SlashBlockProof, _ *SlashBlockContext) { p.Second.PrevHash[0] ^= 1 }},
		{"short-identity", func(p *SlashBlockProof, _ *SlashBlockContext) { p.First.ValidatorPub = p.First.ValidatorPub[:31] }},
		{"short-signature", func(p *SlashBlockProof, _ *SlashBlockContext) { p.Second.Signature = p.Second.Signature[:63] }},
		{"long-signature", func(p *SlashBlockProof, _ *SlashBlockContext) { p.Second.Signature = append(p.Second.Signature, 0) }},
		{"bad-parent-signature", func(_ *SlashBlockProof, c *SlashBlockContext) { c.Parent.Signature[0] ^= 1 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, p, c := slashBlockFixture(t)
			tt.change(&p, &c)
			result, err := VerifySlashBlockProof(p, c)
			if err == nil || result.EventID() != (crypto.Hash32{}) {
				t.Fatalf("invalid evidence returned authorization: %v", err)
			}
		})
	}
	_, p, c := slashBlockFixture(t)
	c.InclusionHeight = ^uint64(0)
	if _, err := VerifySlashBlockProof(p, c); err != nil {
		t.Fatalf("age alone expired evidence while collateral remained retained: %v", err)
	}
}

func TestSlashBlockProofRejectsNonmember(t *testing.T) {
	_, p, c := slashBlockFixture(t)
	_, unrelated, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	c.Committee = []crypto.ValidatorPubKey{unrelated}
	if _, err := VerifySlashBlockProof(p, c); err == nil {
		t.Fatal("valid signatures from a nonmember authorized evidence")
	}
}

func TestSlashBlockProofRejectsSignedInvalidBranches(t *testing.T) {
	for _, invalidCanonical := range []bool{false, true} {
		t.Run(fmt.Sprintf("canonical-%t", invalidCanonical), func(t *testing.T) {
			private, p, c := slashBlockFixture(t)
			bad := &p.Second
			if invalidCanonical {
				bad = &p.First
			}
			// Correctly re-sign an invalid body commitment, rather than relying
			// on a signature failure to simulate historical branch validation.
			bad.MerkleRoot = crypto.HashStr("body-not-present")
			if err := bad.Sign(private); err != nil {
				t.Fatal(err)
			}
			c.CanonicalHash = p.First.Hash()
			if result, err := VerifySlashBlockProof(p, c); err == nil ||
				result.EventID() != (crypto.Hash32{}) {
				t.Fatal("fully signed invalid candidate authorized evidence")
			}
		})
	}
}

func TestSlashBlockProofCallsBothValidatorsWithOwnedHeaders(t *testing.T) {
	_, p, c := slashBlockFixture(t)
	original := SlashBlockProof{First: copySlashHeader(p.First), Second: copySlashHeader(p.Second)}
	var calls []crypto.Hash32
	c.ValidateCandidate = func(parent crypto.Hash32, header BlockHeader) error {
		calls = append(calls, header.Hash())
		header.ValidatorPub[0] ^= 1
		header.Signature[0] ^= 1
		return nil
	}
	verified, err := VerifySlashBlockProof(p, c)
	if err != nil || len(calls) != 2 || calls[0] != p.First.Hash() || calls[1] != p.Second.Hash() {
		t.Fatalf("both exact proposals were not checked: calls=%v err=%v", calls, err)
	}
	if !reflect.DeepEqual(p, original) {
		t.Fatal("callback modified caller evidence")
	}
	for _, header := range []BlockHeader{verified.Evidence().First, verified.Evidence().Second} {
		if !header.VerifySignature() {
			t.Fatal("callback modified verified evidence")
		}
	}
}

func TestSlashBlockProofRejectsSignatureMutations(t *testing.T) {
	for proposal := 0; proposal < 2; proposal++ {
		for offset := 0; offset < 64; offset++ {
			_, p, c := slashBlockFixture(t)
			if proposal == 0 {
				p.First.Signature[offset] ^= 1
			} else {
				p.Second.Signature[offset] ^= 1
			}
			if result, err := VerifySlashBlockProof(p, c); err == nil ||
				result.EventID() != (crypto.Hash32{}) {
				t.Fatalf("accepted signature mutation proposal=%d offset=%d", proposal, offset)
			}
		}
	}
}

func TestSlashBlockProofHistoricalAuthorityRotation(t *testing.T) {
	fork, old, replacement := authorityFixture(t)
	_, p, c := slashBlockFixture(t)
	c.Genesis, c.AuthorityFork = fork.Genesis, fork
	c.Committee = []crypto.ValidatorPubKey{fork.Identity}
	c.Parent.ValidatorPub = append(crypto.ValidatorPubKey(nil), fork.Identity...)
	if err := c.Parent.Sign(replacement); err != nil {
		t.Fatal(err)
	}
	c.ParentHash = c.Parent.Hash()
	for _, header := range []*BlockHeader{&p.First, &p.Second} {
		header.ValidatorPub = append(crypto.ValidatorPubKey(nil), fork.Identity...)
		header.PrevHash = c.ParentHash
		if err := header.Sign(replacement); err != nil {
			t.Fatal(err)
		}
	}
	c.CanonicalHash = p.First.Hash()
	c.InclusionParentHash = c.CanonicalHash
	c.ValidateRetainedCollateral = func(hash crypto.Hash32, height uint64, validator crypto.ValidatorPubKey, offense uint64) error {
		if hash != c.InclusionParentHash || height != 100 || offense != 100 || !bytes.Equal(validator, fork.Identity) {
			return fmt.Errorf("wrong rotated-identity collateral context")
		}
		return nil
	}
	c.ValidateCandidate = func(parent crypto.Hash32, header BlockHeader) error {
		if parent != c.ParentHash {
			return fmt.Errorf("wrong parent")
		}
		return (&Block{Header: header}).Validate(replacement.Public())
	}
	if _, err := VerifySlashBlockProof(p, c); err != nil {
		t.Fatalf("replacement authority rejected: %v", err)
	}
	if err := p.Second.Sign(old); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySlashBlockProof(p, c); err == nil {
		t.Fatal("retired authority authorized an offense after rotation")
	}
}

func TestSlashBlockProofAuthenticatesLegacyParent(t *testing.T) {
	private, p, c := slashBlockFixture(t)
	c.ParentHash = HistoricalHeaderHash(c.Parent, false, false)
	signature, err := private.Sign(c.ParentHash)
	if err != nil {
		t.Fatal(err)
	}
	c.Parent.Signature = signature
	for _, header := range []*BlockHeader{&p.First, &p.Second} {
		header.PrevHash = c.ParentHash
		if err := header.Sign(private); err != nil {
			t.Fatal(err)
		}
	}
	c.CanonicalHash = p.First.Hash()
	c.InclusionParentHash = c.CanonicalHash
	c.ValidateCandidate = func(parent crypto.Hash32, header BlockHeader) error {
		if parent != c.ParentHash || header.PrevHash != parent {
			return fmt.Errorf("wrong legacy parent")
		}
		return (&Block{Header: header}).Validate()
	}
	if _, err := VerifySlashBlockProof(p, c); err != nil {
		t.Fatalf("authenticated historical parent rejected: %v", err)
	}
	c.Parent.Signature[0] ^= 1
	if _, err := VerifySlashBlockProof(p, c); err == nil {
		t.Fatal("unauthenticated legacy parent accepted")
	}
}
