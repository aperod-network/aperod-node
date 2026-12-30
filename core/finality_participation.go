package core

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"

	"github.com/aperod/aperod/crypto"
)

const (
	finalityParticipationMagic   = "FPR1"
	finalityParticipationVersion = byte(1)
	finalityParticipationHeader  = 4 + 1 + 8 + 32 + 4 + 1 + 2 + 2
	finalityParticipationVoteLen = 32 + 1 + 64

	// MaxFinalityParticipationVotes bounds parsing and signature verification
	// work for one canonical participation record.
	MaxFinalityParticipationVotes = 512
)

// FinalityParticipationVote is one signed vote for the preceding canonical
// block. Receipts are carried by the following block to avoid a header-hash
// cycle.
type FinalityParticipationVote struct {
	Validator   crypto.ValidatorPubKey
	VoteVersion uint8
	Signature   []byte
}

// FinalityParticipationReceipt is the chain-committed set of votes known for
// one canonical block. It is evidence of participation, not slash evidence.
type FinalityParticipationReceipt struct {
	Height       uint64
	BlockHash    crypto.Hash32
	ThresholdPPM uint32
	Finalized    bool
	Committee    []crypto.ValidatorPubKey
	Votes        []FinalityParticipationVote
}

func validateFinalityParticipationReceipt(r FinalityParticipationReceipt) error {
	if r.BlockHash == (crypto.Hash32{}) {
		return fmt.Errorf("finality participation: block hash required")
	}
	if len(r.Committee) > MaxFinalityParticipationVotes {
		return fmt.Errorf("finality participation: committee size %d exceeds limit %d", len(r.Committee), MaxFinalityParticipationVotes)
	}
	if len(r.Committee) == 0 {
		if r.ThresholdPPM != 0 || r.Finalized || len(r.Votes) != 0 {
			return fmt.Errorf("finality participation: empty committee has quorum or votes")
		}
	} else if r.ThresholdPPM == 0 || r.ThresholdPPM > 1_000_000 {
		return fmt.Errorf("finality participation: invalid committee threshold")
	}
	if len(r.Committee) > 0 {
		needed, err := RequiredFinalityVotes(len(r.Committee), r.ThresholdPPM)
		if err != nil {
			return fmt.Errorf("finality participation: invalid quorum: %w", err)
		}
		if r.Finalized != (len(r.Votes) >= needed) {
			return fmt.Errorf("finality participation: finalized flag does not match vote quorum")
		}
	}
	for i, validator := range r.Committee {
		if err := crypto.ValidateValidatorPublicKey(validator); err != nil {
			return fmt.Errorf("finality participation: invalid committee key at index %d", i)
		}
		if i > 0 && bytes.Compare(r.Committee[i-1], validator) >= 0 {
			return fmt.Errorf("finality participation: committee must be uniquely sorted")
		}
	}
	if len(r.Votes) > MaxFinalityParticipationVotes {
		return fmt.Errorf("finality participation: vote count %d exceeds limit %d", len(r.Votes), MaxFinalityParticipationVotes)
	}
	for _, vote := range r.Votes {
		i := sort.Search(len(r.Committee), func(i int) bool {
			return bytes.Compare(r.Committee[i], vote.Validator) >= 0
		})
		if i == len(r.Committee) || !bytes.Equal(r.Committee[i], vote.Validator) {
			return fmt.Errorf("finality participation: voter is outside committee")
		}
	}
	for i, vote := range r.Votes {
		if err := crypto.ValidateValidatorPublicKey(vote.Validator); err != nil {
			return fmt.Errorf("finality participation: invalid validator at index %d", i)
		}
		if len(vote.Signature) != 64 ||
			(vote.VoteVersion != crypto.FinalityVoteVersionLegacy &&
				vote.VoteVersion != crypto.FinalityVoteVersionHeightBound) {
			return fmt.Errorf("finality participation: invalid signature or vote version at index %d", i)
		}
		if i > 0 && bytes.Compare(r.Votes[i-1].Validator, vote.Validator) >= 0 {
			return fmt.Errorf("finality participation: validators must be uniquely sorted")
		}
	}
	return nil
}

// EncodeFinalityParticipationReceipt returns the canonical bounded wire form.
func EncodeFinalityParticipationReceipt(r FinalityParticipationReceipt) ([]byte, error) {
	if err := validateFinalityParticipationReceipt(r); err != nil {
		return nil, err
	}
	out := make([]byte, finalityParticipationHeader+len(r.Committee)*32+len(r.Votes)*finalityParticipationVoteLen)
	copy(out[:4], finalityParticipationMagic)
	out[4] = finalityParticipationVersion
	binary.BigEndian.PutUint64(out[5:13], r.Height)
	copy(out[13:45], r.BlockHash[:])
	binary.BigEndian.PutUint32(out[45:49], r.ThresholdPPM)
	if r.Finalized {
		out[49] = 1
	}
	binary.BigEndian.PutUint16(out[50:52], uint16(len(r.Committee)))
	binary.BigEndian.PutUint16(out[52:54], uint16(len(r.Votes)))
	offset := finalityParticipationHeader
	for _, validator := range r.Committee {
		copy(out[offset:offset+32], validator)
		offset += 32
	}
	for _, vote := range r.Votes {
		copy(out[offset:offset+32], vote.Validator)
		offset += 32
		out[offset] = vote.VoteVersion
		offset++
		copy(out[offset:offset+64], vote.Signature)
		offset += 64
	}
	return out, nil
}

// DecodeFinalityParticipationReceipt accepts only canonical, fully bounded
// encodings. Signature cryptography and historical committee membership are
// checked by the consensus engine.
func DecodeFinalityParticipationReceipt(raw []byte) (FinalityParticipationReceipt, error) {
	var receipt FinalityParticipationReceipt
	if len(raw) < finalityParticipationHeader ||
		string(raw[:4]) != finalityParticipationMagic ||
		raw[4] != finalityParticipationVersion {
		return receipt, fmt.Errorf("finality participation: invalid prefix or truncated receipt")
	}
	receipt.Height = binary.BigEndian.Uint64(raw[5:13])
	copy(receipt.BlockHash[:], raw[13:45])
	receipt.ThresholdPPM = binary.BigEndian.Uint32(raw[45:49])
	if raw[49] > 1 {
		return FinalityParticipationReceipt{}, fmt.Errorf("finality participation: invalid finalized flag")
	}
	receipt.Finalized = raw[49] == 1
	committeeCount := int(binary.BigEndian.Uint16(raw[50:52]))
	voteCount := int(binary.BigEndian.Uint16(raw[52:54]))
	expectedLen := finalityParticipationHeader + committeeCount*32 + voteCount*finalityParticipationVoteLen
	if committeeCount > MaxFinalityParticipationVotes || voteCount > MaxFinalityParticipationVotes ||
		len(raw) != expectedLen {
		return FinalityParticipationReceipt{}, fmt.Errorf("finality participation: invalid count or encoded length")
	}
	receipt.Committee = make([]crypto.ValidatorPubKey, committeeCount)
	offset := finalityParticipationHeader
	for i := range receipt.Committee {
		receipt.Committee[i] = append(crypto.ValidatorPubKey(nil), raw[offset:offset+32]...)
		offset += 32
	}
	receipt.Votes = make([]FinalityParticipationVote, voteCount)
	for i := range receipt.Votes {
		receipt.Votes[i].Validator = append(crypto.ValidatorPubKey(nil), raw[offset:offset+32]...)
		offset += 32
		receipt.Votes[i].VoteVersion = raw[offset]
		offset++
		receipt.Votes[i].Signature = append([]byte(nil), raw[offset:offset+64]...)
		offset += 64
	}
	if err := validateFinalityParticipationReceipt(receipt); err != nil {
		return FinalityParticipationReceipt{}, err
	}
	canonical, err := EncodeFinalityParticipationReceipt(receipt)
	if err != nil || !bytes.Equal(canonical, raw) {
		return FinalityParticipationReceipt{}, fmt.Errorf("finality participation: non-canonical encoding")
	}
	return receipt, nil
}

// FinalityParticipationTx builds the consensus-only receipt transaction.
func FinalityParticipationTx(receipt FinalityParticipationReceipt) (Transaction, error) {
	raw, err := EncodeFinalityParticipationReceipt(receipt)
	if err != nil {
		return Transaction{}, err
	}
	return Transaction{Version: TxVersionFinalityParticipation, Extra: raw}, nil
}
