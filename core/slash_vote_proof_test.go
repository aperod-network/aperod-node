package core

import (
	"bytes"
	"fmt"
	"math"
	"reflect"
	"sort"
	"testing"

	"github.com/aperod/aperod/crypto"
)

func signSlashProofForTest(t testing.TB, private crypto.ValidatorPrivKey, p *SlashVoteProof) {
	t.Helper()
	for _, vote := range []struct {
		hash      crypto.Hash32
		signature *[64]byte
	}{{p.BlockHash1, &p.Signature1}, {p.BlockHash2, &p.Signature2}} {
		message, err := crypto.RoundBoundFinalityVoteMessage(
			p.Genesis, p.Height, p.Round, p.Phase, vote.hash,
		)
		if err != nil {
			t.Fatal(err)
		}
		signature, err := private.Sign(message)
		if err != nil {
			t.Fatal(err)
		}
		copy(vote.signature[:], signature)
	}
}

func slashProofFixture(t testing.TB) (crypto.ValidatorPrivKey, SlashVoteProof, SlashVoteContext) {
	t.Helper()
	private, public, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	header := BlockHeader{
		Height: 100, PrevHash: crypto.HashStr("parent"), MerkleRoot: MerkleRoot(nil),
		Timestamp: 1000, Round: 100, ValidatorPub: public,
	}
	if err := header.Sign(private); err != nil {
		t.Fatal(err)
	}
	second := header
	second.Timestamp++
	if err := second.Sign(private); err != nil {
		t.Fatal(err)
	}
	p := SlashVoteProof{
		Genesis: crypto.HashStr("mainnet-genesis"), Height: header.Height,
		Round: header.Round, Phase: crypto.FinalityVotePhaseCommit,
		BlockHash1: header.Hash(), BlockHash2: second.Hash(),
	}
	copy(p.Validator[:], public)
	signSlashProofForTest(t, private, &p)
	context := SlashVoteContext{
		Genesis: p.Genesis, ActivationHeight: 100, InclusionHeight: 101,
		CanonicalHeader: header, Committee: []crypto.ValidatorPubKey{public},
		ValidateConflictingCandidate: func(height uint64, round uint32, hash crypto.Hash32) error {
			if height != header.Height || round != header.Round || hash != second.Hash() {
				return fmt.Errorf("unexpected conflicting candidate")
			}
			return nil
		},
	}
	if _, err := VerifySlashVoteProof(p, context); err != nil {
		t.Fatalf("valid cryptographic control failed: %v", err)
	}
	return private, p, context
}

func rejectSlashProof(t testing.TB, p SlashVoteProof, c SlashVoteContext) {
	t.Helper()
	verified, err := VerifySlashVoteProof(p, c)
	if err == nil || verified != (VerifiedSlashVoteProof{}) {
		t.Fatal("invalid proof returned an authorization")
	}
}

func TestSlashVoteProofCanonicalEncodingAndNoAliases(t *testing.T) {
	_, p, context := slashProofFixture(t)
	original := p
	raw, err := p.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if p != original || len(raw) != SlashVoteProofSize {
		t.Fatal("encoder mutated input or changed the binary contract")
	}
	decoded, err := DecodeSlashVoteProof(raw)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifySlashVoteProof(decoded, context)
	if err != nil {
		t.Fatal(err)
	}
	if verified.Evidence() != p.canonical() || verified.InclusionHeight() != context.InclusionHeight ||
		verified.EventID() == (crypto.Hash32{}) {
		t.Fatal("wrong authenticated result")
	}
	owned := verified.Evidence()
	owned.Signature1[0] ^= 1
	raw[slashProofSignature1Offset] ^= 1
	if verified.Evidence() != p.canonical() {
		t.Fatal("authenticated proof aliases mutable caller memory")
	}
	swapped := p
	swapped.BlockHash1, swapped.BlockHash2 = p.BlockHash2, p.BlockHash1
	swapped.Signature1, swapped.Signature2 = p.Signature2, p.Signature1
	secondRaw, err := swapped.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	firstRaw, err := p.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstRaw, secondRaw) {
		t.Fatal("swapping the two votes changed canonical encoding")
	}
}

func TestSlashVoteProofEveryByteMutationRejects(t *testing.T) {
	_, p, context := slashProofFixture(t)
	raw, err := p.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	for i := range raw {
		mutated := append([]byte(nil), raw...)
		mutated[i] ^= 1
		decoded, decodeErr := DecodeSlashVoteProof(mutated)
		if decodeErr == nil {
			_, verifyErr := VerifySlashVoteProof(decoded, context)
			if verifyErr == nil {
				t.Fatalf("accepted modified proof byte %d", i)
			}
		}
	}
	for length := 0; length < SlashVoteProofSize; length++ {
		if _, err := DecodeSlashVoteProof(raw[:length]); err == nil {
			t.Fatalf("accepted truncated proof at %d bytes", length)
		}
	}
	if _, err := DecodeSlashVoteProof(append(raw, 0)); err == nil {
		t.Fatal("accepted trailing data")
	}
	reversed := append([]byte(nil), raw...)
	copy(reversed[slashProofBlock1Offset:slashProofBlock2Offset], raw[slashProofBlock2Offset:])
	copy(reversed[slashProofBlock2Offset:], raw[slashProofBlock1Offset:slashProofSignature2Offset])
	if _, err := DecodeSlashVoteProof(reversed); err == nil {
		t.Fatal("accepted noncanonical vote order")
	}
}

func TestSlashVoteProofTrustedContextBoundaries(t *testing.T) {
	_, p, context := slashProofFixture(t)
	tests := []struct {
		name   string
		change func(*SlashVoteContext)
	}{
		{"genesis", func(c *SlashVoteContext) { c.Genesis = crypto.HashStr("other-network") }},
		{"disabled", func(c *SlashVoteContext) { c.ActivationHeight = 0 }},
		{"before-fork", func(c *SlashVoteContext) { c.ActivationHeight = p.Height + 1 }},
		{"same-height", func(c *SlashVoteContext) { c.InclusionHeight = p.Height }},
		{"future", func(c *SlashVoteContext) { c.InclusionHeight = p.Height - 1 }},
		{"expired", func(c *SlashVoteContext) { c.InclusionHeight = p.Height + SlashVoteProofWindow + 1 }},
		{"wrong-anchor-height", func(c *SlashVoteContext) { c.CanonicalHeader.Height++ }},
		{"wrong-anchor-round", func(c *SlashVoteContext) { c.CanonicalHeader.Round++ }},
		{"wrong-anchor-hash", func(c *SlashVoteContext) { c.CanonicalHeader.Timestamp += 2 }},
		{"empty-committee", func(c *SlashVoteContext) { c.Committee = nil }},
		{"duplicate-committee", func(c *SlashVoteContext) { c.Committee = append(c.Committee, p.Validator[:]) }},
		{"malformed-committee", func(c *SlashVoteContext) { c.Committee = []crypto.ValidatorPubKey{make([]byte, 31)} }},
		{"too-many-members", func(c *SlashVoteContext) { c.Committee = make([]crypto.ValidatorPubKey, 513) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			c := context
			test.change(&c)
			rejectSlashProof(t, p, c)
		})
	}
	context.InclusionHeight = p.Height + SlashVoteProofWindow
	if _, err := VerifySlashVoteProof(p, context); err != nil {
		t.Fatal("last valid evidence height rejected", err)
	}
	if SlashVoteProofWindow >= UnbondingBlocks || SlashVoteProofWindow >= PartialUnbondingBlocks {
		t.Fatal("evidence can arrive after the shorter collateral lock has ended")
	}
	_, outsider, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	c := context
	c.Committee = []crypto.ValidatorPubKey{outsider}
	rejectSlashProof(t, p, c)
	c.Committee = []crypto.ValidatorPubKey{p.Validator[:], outsider}
	sort.Slice(c.Committee, func(i, j int) bool { return bytes.Compare(c.Committee[i], c.Committee[j]) > 0 })
	rejectSlashProof(t, p, c)
}

func TestSlashVoteProofCandidatesAndOldSignaturesCannotSlash(t *testing.T) {
	private, p, context := slashProofFixture(t)
	candidateValidationCalls := 0
	guardedContext := context
	guardedContext.ValidateConflictingCandidate = func(height uint64, round uint32, hash crypto.Hash32) error {
		candidateValidationCalls++
		return context.ValidateConflictingCandidate(height, round, hash)
	}
	for _, version := range []uint8{crypto.FinalityVoteVersionLegacy, crypto.FinalityVoteVersionHeightBound} {
		old := p
		signature1, err := private.Sign(crypto.FinalityVoteMessage(version, p.Height, p.BlockHash1))
		if err != nil {
			t.Fatal(err)
		}
		signature2, err := private.Sign(crypto.FinalityVoteMessage(version, p.Height, p.BlockHash2))
		if err != nil {
			t.Fatal(err)
		}
		copy(old.Signature1[:], signature1)
		copy(old.Signature2[:], signature2)
		rejectSlashProof(t, old, guardedContext)
		if candidateValidationCalls != 0 {
			t.Fatal("invalid vote signatures triggered expensive candidate validation")
		}
	}
	chainBound := p
	for _, vote := range []struct {
		hash      crypto.Hash32
		signature *[64]byte
	}{{p.BlockHash1, &chainBound.Signature1}, {p.BlockHash2, &chainBound.Signature2}} {
		message, err := crypto.ChainBoundFinalityVoteMessage(p.Genesis, p.Height, vote.hash)
		if err != nil {
			t.Fatal(err)
		}
		signature, err := private.Sign(message)
		if err != nil {
			t.Fatal(err)
		}
		copy(vote.signature[:], signature)
	}
	rejectSlashProof(t, chainBound, context)
	headersOnly := p
	signature1, err := private.Sign(p.BlockHash1)
	if err != nil {
		t.Fatal(err)
	}
	signature2, err := private.Sign(p.BlockHash2)
	if err != nil {
		t.Fatal(err)
	}
	copy(headersOnly.Signature1[:], signature1)
	copy(headersOnly.Signature2[:], signature2)
	rejectSlashProof(t, headersOnly, context)
	oneVote := p
	oneVote.Signature2 = [64]byte{}
	rejectSlashProof(t, oneVote, context)
	retargeted := p
	retargeted.Genesis = crypto.HashStr("other-genesis")
	otherContext := context
	otherContext.Genesis = retargeted.Genesis
	rejectSlashProof(t, retargeted, otherContext)
	duplicate := p
	duplicate.BlockHash2, duplicate.Signature2 = p.BlockHash1, p.Signature1
	rejectSlashProof(t, duplicate, context)
	otherRound := p
	otherRound.Round++
	rejectSlashProof(t, otherRound, context)
	otherPhase := p
	otherPhase.Phase = crypto.FinalityVotePhasePrepare
	rejectSlashProof(t, otherPhase, context)
	invalidCandidate := context
	invalidCandidate.ValidateConflictingCandidate = func(uint64, uint32, crypto.Hash32) error {
		return fmt.Errorf("candidate failed historical consensus validation")
	}
	rejectSlashProof(t, p, invalidCandidate)
	missingCandidateValidation := context
	missingCandidateValidation.ValidateConflictingCandidate = nil
	rejectSlashProof(t, p, missingCandidateValidation)
}

func TestSlashVoteProofReplayIDDoesNotDependOnPair(t *testing.T) {
	private, p, context := slashProofFixture(t)
	first, err := VerifySlashVoteProof(p, context)
	if err != nil {
		t.Fatal(err)
	}
	third := p
	third.BlockHash2 = crypto.HashStr("third-conflicting-block")
	signSlashProofForTest(t, private, &third)
	thirdContext := context
	thirdContext.ValidateConflictingCandidate = func(height uint64, round uint32, hash crypto.Hash32) error {
		if height != third.Height || round != third.Round || hash != third.BlockHash2 {
			return fmt.Errorf("unexpected third candidate")
		}
		return nil
	}
	thirdVerified, err := VerifySlashVoteProof(third, thirdContext)
	if err != nil {
		t.Fatal(err)
	}
	swapped := p
	swapped.BlockHash1, swapped.BlockHash2 = p.BlockHash2, p.BlockHash1
	swapped.Signature1, swapped.Signature2 = p.Signature2, p.Signature1
	swappedVerified, err := VerifySlashVoteProof(swapped, context)
	if err != nil {
		t.Fatal(err)
	}
	if first.EventID() != thirdVerified.EventID() || first.EventID() != swappedVerified.EventID() {
		t.Fatal("one offense generated multiple replay-fence identities")
	}
	otherRound := p
	otherRoundHeader := context.CanonicalHeader
	otherRoundHeader.Round++
	if err := otherRoundHeader.Sign(private); err != nil {
		t.Fatal(err)
	}
	otherRound.Round = otherRoundHeader.Round
	otherRound.BlockHash1 = otherRoundHeader.Hash()
	otherRound.BlockHash2 = crypto.HashStr("round-specific-conflicting-block")
	signSlashProofForTest(t, private, &otherRound)
	otherRoundContext := context
	otherRoundContext.CanonicalHeader = otherRoundHeader
	otherRoundContext.ValidateConflictingCandidate = func(height uint64, round uint32, hash crypto.Hash32) error {
		if height != otherRoundHeader.Height || round != otherRoundHeader.Round ||
			hash != otherRound.BlockHash2 {
			return fmt.Errorf("unexpected conflicting candidate")
		}
		return nil
	}
	otherRoundVerified, err := VerifySlashVoteProof(otherRound, otherRoundContext)
	if err != nil {
		t.Fatal(err)
	}
	if first.EventID() == otherRoundVerified.EventID() {
		t.Fatal("a distinct round was collapsed into the same offense identity")
	}
}

func TestSlashVoteProofAuthorityRotationAndHistoricalHeight(t *testing.T) {
	private, p, context := slashProofFixture(t)
	replacement, replacementPub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	fork := &ValidatorAuthorityFork{
		Version: 1, Genesis: p.Genesis, Height: 80,
		Parent: crypto.HashStr("fork-parent"), Identity: p.Validator[:], Replacement: replacementPub,
		RegistrySHA256: crypto.HashStr("registry"), LegacyWitnessSHA256: crypto.HashStr("witness"),
	}
	fork.Possession, err = replacement.Sign(fork.Message())
	if err != nil {
		t.Fatal(err)
	}
	context.AuthorityFork = fork
	rejectSlashProof(t, p, context) // former private key no longer has signing authority
	signSlashProofForTest(t, replacement, &p)
	before := fork.Clone()
	if _, err := VerifySlashVoteProof(p, context); err != nil {
		t.Fatal("replacement authority rejected", err)
	}
	if !reflect.DeepEqual(fork, before) {
		t.Fatal("proof validation mutated the authority rule")
	}
	for _, height := range []uint64{79, 80} {
		earlier := p
		earlier.Height = height
		c := context
		c.ActivationHeight, c.InclusionHeight = 1, height+1
		c.CanonicalHeader.Height = height
		earlier.BlockHash1 = c.CanonicalHeader.Hash()
		c.ValidateConflictingCandidate = func(candidateHeight uint64, round uint32, hash crypto.Hash32) error {
			if candidateHeight != earlier.Height || round != earlier.Round || hash != earlier.BlockHash2 {
				return fmt.Errorf("unexpected historical conflicting candidate")
			}
			return nil
		}
		if height < fork.Height {
			signSlashProofForTest(t, private, &earlier)
		} else {
			signSlashProofForTest(t, replacement, &earlier)
		}
		if _, err := VerifySlashVoteProof(earlier, c); err != nil {
			t.Fatalf("historical authority at height %d rejected: %v", height, err)
		}
	}
	other := fork.Clone()
	other.Genesis = crypto.HashStr("other-genesis")
	other.Possession, err = replacement.Sign(other.Message())
	if err != nil {
		t.Fatal(err)
	}
	context.AuthorityFork = other
	rejectSlashProof(t, p, context)
}

func TestSlashVoteProofNoOverflowAtMaximumHeight(t *testing.T) {
	private, p, context := slashProofFixture(t)
	p.Height = math.MaxUint64 - 1
	context.CanonicalHeader.Height = p.Height
	p.BlockHash1 = context.CanonicalHeader.Hash()
	context.ActivationHeight, context.InclusionHeight = p.Height, math.MaxUint64
	context.ValidateConflictingCandidate = func(height uint64, round uint32, hash crypto.Hash32) error {
		if height != p.Height || round != p.Round || hash != p.BlockHash2 {
			return fmt.Errorf("unexpected maximum-height conflicting candidate")
		}
		return nil
	}
	signSlashProofForTest(t, private, &p)
	if _, err := VerifySlashVoteProof(p, context); err != nil {
		t.Fatal(err)
	}
	context.InclusionHeight = 1
	rejectSlashProof(t, p, context)
}

func FuzzSlashVoteProofDecoder(f *testing.F) {
	_, p, _ := slashProofFixture(f)
	raw, err := p.MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, raw []byte) {
		decoded, err := DecodeSlashVoteProof(raw)
		if err != nil {
			return
		}
		roundtrip, err := decoded.MarshalBinary()
		if err != nil || !bytes.Equal(roundtrip, raw) {
			t.Fatal("decoder accepted a noncanonical encoding")
		}
	})
}
