package crypto

import (
	"encoding/binary"
	"fmt"
)

// Finality vote versions distinguish historical and height-bound signing formats.
const (
	FinalityVoteVersionLegacy      uint8 = 1
	FinalityVoteVersionHeightBound uint8 = 2
	// FinalityVoteVersionChainBound is reserved for a coordinated future fork.
	// Existing version selectors and engines do not enable it automatically.
	FinalityVoteVersionChainBound uint8 = 3
	// FinalityVoteVersionRoundBound is reserved for a future coordinated
	// consensus migration. It binds finality evidence to a chain, height, round,
	// and explicit vote phase; current engines do not accept it.
	FinalityVoteVersionRoundBound uint8 = 4
)

// FinalityVotePhase identifies the consensus phase covered by a round-bound
// finality signature. These values are consensus wire data.
type FinalityVotePhase uint8

// FinalityVotePhasePrepare and FinalityVotePhaseCommit identify the phase
// covered by a round-bound finality signature.
const (
	FinalityVotePhasePrepare FinalityVotePhase = 1
	FinalityVotePhaseCommit  FinalityVotePhase = 2
)

// FinalityVoteVersionAt selects the signature format, not a block validation
// rule. An unset activation leaves the legacy format in place.
func FinalityVoteVersionAt(height, activation uint64) uint8 {
	if activation != 0 && height >= activation {
		return FinalityVoteVersionHeightBound
	}
	return FinalityVoteVersionLegacy
}

// ChainBoundFinalityVoteMessage returns a future version-three vote digest.
// Unlike historical votes, it binds the canonical genesis as well as height.
// It is deliberately separate from FinalityVoteMessage: callers without a
// trusted genesis cannot accidentally produce a valid version-three message.
func ChainBoundFinalityVoteMessage(genesis Hash32, height uint64, blockHash Hash32) (Hash32, error) {
	if genesis == (Hash32{}) || height == 0 || blockHash == (Hash32{}) {
		return Hash32{}, fmt.Errorf("finality v3: nonzero genesis, height and block hash required")
	}
	var heightBytes [8]byte
	binary.BigEndian.PutUint64(heightBytes[:], height)
	return HashBytes([]byte("aperod/finalize/v3"), genesis[:], heightBytes[:], blockHash[:]), nil
}

// ValidateValidatorPublicKey requires a canonical, nonidentity prime-subgroup
// Ed25519 authority for new protocol formats. Historical verification is not
// changed by this helper.
func ValidateValidatorPublicKey(pub ValidatorPubKey) error {
	if len(pub) != 32 {
		return fmt.Errorf("validator authority: expected 32 bytes, got %d", len(pub))
	}
	var encoded Point32
	copy(encoded[:], pub)
	if _, err := checkedCLSAGPrimePoint(encoded, "validator authority"); err != nil {
		return fmt.Errorf("validator authority: %w", err)
	}
	return nil
}

// VerifyChainBoundFinalityVote checks only version-three signatures and strict
// public keys. Legacy/height-only signatures cannot authorize this format.
func VerifyChainBoundFinalityVote(genesis Hash32, height uint64, blockHash Hash32, authority ValidatorPubKey, signature []byte) error {
	message, err := ChainBoundFinalityVoteMessage(genesis, height, blockHash)
	if err != nil {
		return err
	}
	if err := ValidateValidatorPublicKey(authority); err != nil {
		return err
	}
	if !authority.Verify(message, signature) {
		return fmt.Errorf("finality v3: invalid signature")
	}
	return nil
}

// RoundBoundFinalityVoteMessage returns the reserved v4 digest. It binds the
// chain, height, proposer round, vote phase, and block hash so evidence from a
// different round or phase cannot be replayed as equivocation proof.
func RoundBoundFinalityVoteMessage(
	genesis Hash32,
	height uint64,
	round uint32,
	phase FinalityVotePhase,
	blockHash Hash32,
) (Hash32, error) {
	if genesis == (Hash32{}) || height == 0 || blockHash == (Hash32{}) {
		return Hash32{}, fmt.Errorf("finality v4: nonzero genesis, height and block hash required")
	}
	if phase != FinalityVotePhasePrepare && phase != FinalityVotePhaseCommit {
		return Hash32{}, fmt.Errorf("finality v4: unsupported vote phase %d", phase)
	}
	var heightBytes [8]byte
	var roundBytes [4]byte
	binary.BigEndian.PutUint64(heightBytes[:], height)
	binary.BigEndian.PutUint32(roundBytes[:], round)
	return HashBytes(
		[]byte("aperod/finalize/v4"),
		genesis[:],
		heightBytes[:],
		roundBytes[:],
		[]byte{byte(phase)},
		blockHash[:],
	), nil
}

// VerifyRoundBoundFinalityVote verifies a reserved v4 vote with a strict
// validator key. This helper does not activate v4 in consensus.
func VerifyRoundBoundFinalityVote(
	genesis Hash32,
	height uint64,
	round uint32,
	phase FinalityVotePhase,
	blockHash Hash32,
	authority ValidatorPubKey,
	signature []byte,
) error {
	message, err := RoundBoundFinalityVoteMessage(genesis, height, round, phase, blockHash)
	if err != nil {
		return err
	}
	if err := ValidateValidatorPublicKey(authority); err != nil {
		return err
	}
	if !authority.Verify(message, signature) {
		return fmt.Errorf("finality v4: invalid signature")
	}
	return nil
}

// FinalityVoteMessage returns the signed digest for a finality vote.
// Version 1 is retained for historical certificates. Version 2 binds the
// height as well as the block hash, preventing a signature from being
// replayed as a vote for another height.
func FinalityVoteMessage(version uint8, height uint64, blockHash Hash32) Hash32 {
	switch version {
	case 0, FinalityVoteVersionLegacy:
		return HashBytes([]byte("aperod/finalize/v1"), blockHash[:])
	case FinalityVoteVersionHeightBound:
		var heightBytes [8]byte
		binary.BigEndian.PutUint64(heightBytes[:], height)
		return HashBytes([]byte("aperod/finalize/v2"), heightBytes[:], blockHash[:])
	default:
		return Hash32{}
	}
}
