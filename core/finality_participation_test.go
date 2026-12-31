package core

import (
	"bytes"
	"testing"

	"github.com/aperod/aperod/crypto"
)

func TestFinalityParticipationReceiptCanonicalRoundTrip(t *testing.T) {
	_, pubA, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	_, pubB, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Compare(pubA, pubB) > 0 {
		pubA, pubB = pubB, pubA
	}
	receipt := FinalityParticipationReceipt{
		Height: 9, BlockHash: crypto.HashBytes([]byte("canonical participation block")),
		ThresholdPPM: 667_000, Finalized: true,
		Committee: []crypto.ValidatorPubKey{pubA, pubB},
		Votes: []FinalityParticipationVote{
			{Validator: pubA, VoteVersion: crypto.FinalityVoteVersionLegacy, Signature: bytes.Repeat([]byte{1}, 64)},
			{Validator: pubB, VoteVersion: crypto.FinalityVoteVersionHeightBound, Signature: bytes.Repeat([]byte{2}, 64)},
		},
	}
	tx, err := FinalityParticipationTx(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if tx.IsCoinbase() || !tx.IsFinalityParticipation() || tx.Fee != 0 {
		t.Fatalf("unexpected receipt transaction envelope: %+v", tx)
	}
	if err := tx.Validate(); err != nil {
		t.Fatalf("receipt transaction validation: %v", err)
	}
	got, err := DecodeFinalityParticipationReceipt(tx.Extra)
	if err != nil {
		t.Fatal(err)
	}
	if got.Height != receipt.Height || got.BlockHash != receipt.BlockHash || len(got.Committee) != 2 || len(got.Votes) != 2 ||
		!got.Votes[0].Validator.Equals(pubA) || !bytes.Equal(got.Votes[1].Signature, receipt.Votes[1].Signature) {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
}

func TestFinalityParticipationReceiptRejectsMalformedOrNonCanonicalData(t *testing.T) {
	_, pubA, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	_, pubB, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	valid := FinalityParticipationReceipt{
		Height: 1, BlockHash: crypto.HashBytes([]byte("block")),
		ThresholdPPM: 667_000, Finalized: true,
		Committee: []crypto.ValidatorPubKey{pubA, pubB},
		Votes: []FinalityParticipationVote{
			{Validator: pubA, VoteVersion: crypto.FinalityVoteVersionHeightBound, Signature: bytes.Repeat([]byte{1}, 64)},
			{Validator: pubB, VoteVersion: crypto.FinalityVoteVersionHeightBound, Signature: bytes.Repeat([]byte{2}, 64)},
		},
	}
	if bytes.Compare(pubA, pubB) > 0 {
		valid.Committee[0], valid.Committee[1] = valid.Committee[1], valid.Committee[0]
		valid.Votes[0], valid.Votes[1] = valid.Votes[1], valid.Votes[0]
	}
	validRaw, err := EncodeFinalityParticipationReceipt(valid)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func([]byte) []byte{
		"trailing bytes": func(raw []byte) []byte { return append(raw, 0) },
		"truncated vote": func(raw []byte) []byte { return raw[:len(raw)-1] },
		"unsupported version": func(raw []byte) []byte {
			cp := append([]byte(nil), raw...)
			voteStart := finalityParticipationHeader + len(valid.Committee)*32
			cp[voteStart+32] = 99
			return cp
		},
		"duplicate validator": func(raw []byte) []byte {
			cp := append([]byte(nil), raw...)
			voteStart := finalityParticipationHeader + len(valid.Committee)*32
			copy(cp[voteStart+finalityParticipationVoteLen:voteStart+finalityParticipationVoteLen+32],
				cp[voteStart:voteStart+32])
			return cp
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeFinalityParticipationReceipt(mutate(validRaw)); err == nil {
				t.Fatal("malformed receipt was accepted")
			}
		})
	}
	valid.BlockHash = crypto.Hash32{}
	if _, err := EncodeFinalityParticipationReceipt(valid); err == nil {
		t.Fatal("zero block hash was accepted")
	}
}

func TestFinalityParticipationReceiptAllowsEmptySetAndBoundsCount(t *testing.T) {
	empty := FinalityParticipationReceipt{Height: 2, BlockHash: crypto.HashBytes([]byte("block"))}
	if raw, err := EncodeFinalityParticipationReceipt(empty); err != nil {
		t.Fatalf("empty partial receipt: %v", err)
	} else if got, err := DecodeFinalityParticipationReceipt(raw); err != nil || len(got.Votes) != 0 {
		t.Fatalf("empty partial receipt decode: votes=%d err=%v", len(got.Votes), err)
	}
	tooMany := FinalityParticipationReceipt{
		Height: 2, BlockHash: crypto.HashBytes([]byte("block")),
		Votes: make([]FinalityParticipationVote, MaxFinalityParticipationVotes+1),
	}
	if _, err := EncodeFinalityParticipationReceipt(tooMany); err == nil {
		t.Fatal("oversized participation receipt was accepted")
	}
}
