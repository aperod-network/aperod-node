package crypto

import (
	"encoding/hex"
	"math"
	"testing"
)

func TestChainBoundFinalityVoteIndependentVector(t *testing.T) {
	message, err := ChainBoundFinalityVoteMessage(Hash32{1}, 9, Hash32{2})
	if err != nil {
		t.Fatal(err)
	}
	// Independently computed with Python hashlib.sha256 and int.to_bytes.
	const want = "13c7a40a41a0ea7fc4699d0570b87a587db47a858d1bfee1c4a7fe0e013d5ffb"
	if hex.EncodeToString(message[:]) != want {
		t.Fatalf("chain-bound vote digest = %x", message)
	}
}

func TestRoundBoundFinalityVoteIndependentVector(t *testing.T) {
	message, err := RoundBoundFinalityVoteMessage(
		Hash32{1}, 9, 7, FinalityVotePhaseCommit, Hash32{2},
	)
	if err != nil {
		t.Fatal(err)
	}
	// Independently computed with Python hashlib.sha256 and int.to_bytes.
	const want = "ac76a81a3ea74a9f4f7e6b62f9d1d9661edf96640fcefdef504cc550d36a45d6"
	if hex.EncodeToString(message[:]) != want {
		t.Fatalf("round-bound vote digest = %x", message)
	}
}

func TestChainBoundFinalityVoteValidAndLegacyControls(t *testing.T) {
	private, public, err := GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	genesis, block := HashStr("mainnet-genesis"), HashStr("canonical-block")
	message, err := ChainBoundFinalityVoteMessage(genesis, 99, block)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := private.Sign(message)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyChainBoundFinalityVote(genesis, 99, block, public, signature); err != nil {
		t.Fatal(err)
	}
	for _, version := range []uint8{FinalityVoteVersionLegacy, FinalityVoteVersionHeightBound} {
		legacy, signErr := private.Sign(FinalityVoteMessage(version, 99, block))
		if signErr != nil {
			t.Fatal(signErr)
		}
		if VerifyChainBoundFinalityVote(genesis, 99, block, public, legacy) == nil {
			t.Fatalf("historical version %d signature authorized a chain-bound vote", version)
		}
	}
	if VerifyChainBoundFinalityVote(HashStr("other-genesis"), 99, block, public, signature) == nil ||
		VerifyChainBoundFinalityVote(genesis, 100, block, public, signature) == nil ||
		VerifyChainBoundFinalityVote(genesis, 99, HashStr("other-block"), public, signature) == nil {
		t.Fatal("signature was replayed across a chain, height or block")
	}
	_, other, err := GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	if VerifyChainBoundFinalityVote(genesis, 99, block, other, signature) == nil {
		t.Fatal("accepted signature from another authority")
	}
	for _, length := range []int{0, 1, 63, 65} {
		if VerifyChainBoundFinalityVote(genesis, 99, block, public, make([]byte, length)) == nil {
			t.Fatal("accepted malformed signature")
		}
	}
}

func TestChainBoundFinalityVoteFailsClosedWithoutGenesis(t *testing.T) {
	for _, input := range []struct {
		genesis Hash32
		height  uint64
		block   Hash32
	}{{Hash32{}, 1, Hash32{2}}, {Hash32{1}, 0, Hash32{2}}, {Hash32{1}, 1, Hash32{}}} {
		message, err := ChainBoundFinalityVoteMessage(input.genesis, input.height, input.block)
		if err == nil || message != (Hash32{}) {
			t.Fatal("missing chain context returned a valid-looking message")
		}
	}
	if FinalityVoteMessage(FinalityVoteVersionChainBound, 1, Hash32{2}) != (Hash32{}) {
		t.Fatal("genesis-less historical API accepted version three")
	}
	for _, height := range []uint64{0, 1, math.MaxUint64} {
		for _, activation := range []uint64{0, 1, math.MaxUint64} {
			version := FinalityVoteVersionAt(height, activation)
			if version == FinalityVoteVersionChainBound || version == FinalityVoteVersionRoundBound {
				t.Fatalf("historical schedule silently activated reserved version %d", version)
			}
		}
	}
}

func TestRoundBoundFinalityVoteBindsRoundAndPhase(t *testing.T) {
	private, public, err := GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	genesis, block := HashStr("round-bound-genesis"), HashStr("round-bound-block")
	message, err := RoundBoundFinalityVoteMessage(genesis, 99, 7, FinalityVotePhaseCommit, block)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := private.Sign(message)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyRoundBoundFinalityVote(
		genesis, 99, 7, FinalityVotePhaseCommit, block, public, signature,
	); err != nil {
		t.Fatal(err)
	}
	for _, altered := range []struct {
		genesis Hash32
		height  uint64
		round   uint32
		phase   FinalityVotePhase
		block   Hash32
	}{
		{HashStr("other-genesis"), 99, 7, FinalityVotePhaseCommit, block},
		{genesis, 100, 7, FinalityVotePhaseCommit, block},
		{genesis, 99, 8, FinalityVotePhaseCommit, block},
		{genesis, 99, 7, FinalityVotePhasePrepare, block},
		{genesis, 99, 7, FinalityVotePhaseCommit, HashStr("other-block")},
	} {
		if err := VerifyRoundBoundFinalityVote(
			altered.genesis, altered.height, altered.round, altered.phase,
			altered.block, public, signature,
		); err == nil {
			t.Fatal("signature replayed across chain, height, round, phase, or block")
		}
	}
	if err := VerifyRoundBoundFinalityVote(
		genesis, 99, 7, FinalityVotePhaseCommit, block, public, make([]byte, 63),
	); err == nil {
		t.Fatal("accepted malformed signature")
	}
}

func TestRoundBoundFinalityVoteRejectsMissingContext(t *testing.T) {
	for _, input := range []struct {
		genesis Hash32
		height  uint64
		phase   FinalityVotePhase
		block   Hash32
	}{
		{Hash32{}, 1, FinalityVotePhaseCommit, Hash32{2}},
		{Hash32{1}, 0, FinalityVotePhaseCommit, Hash32{2}},
		{Hash32{1}, 1, 0, Hash32{2}},
		{Hash32{1}, 1, 3, Hash32{2}},
		{Hash32{1}, 1, FinalityVotePhaseCommit, Hash32{}},
	} {
		message, err := RoundBoundFinalityVoteMessage(
			input.genesis, input.height, 0, input.phase, input.block,
		)
		if err == nil || message != (Hash32{}) {
			t.Fatal("invalid context returned a valid-looking round-bound vote")
		}
	}
}

func TestNewFinalityAuthorityRejectsInvalidSubgroups(t *testing.T) {
	identity := make([]byte, 32)
	identity[0] = 1
	noncanonical := make([]byte, 32)
	for i := range noncanonical {
		noncanonical[i] = 255
	}
	for _, public := range []ValidatorPubKey{
		nil, make([]byte, 31), make([]byte, 33), make([]byte, 32), identity, noncanonical,
	} {
		if ValidateValidatorPublicKey(public) == nil {
			t.Fatal("new authority format accepted malformed/identity/torsion key")
		}
	}
}
