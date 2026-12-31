package core

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/aperod/aperod/crypto"
)

// NewSlashStateCheckpoint builds the unsigned statement for exported sections
// at the parent of activationHeight.
func NewSlashStateCheckpoint(
	genesis crypto.Hash32, activationHeight, height uint64, blockHash crypto.Hash32, sections []SlashStateSection,
) (SlashStateCheckpoint, error) {
	root, err := ComputeSlashStateRoot(sections)
	if err != nil {
		return SlashStateCheckpoint{}, err
	}
	checkpoint := SlashStateCheckpoint{
		Version: SlashStateCheckpointVersion, Genesis: genesis, ActivationHeight: activationHeight,
		Height: height, BlockHash: blockHash, StateRoot: root,
		Sections: append([]SlashStateSection(nil), sections...),
	}
	return checkpoint, validateSlashStateCheckpointShape(checkpoint)
}

// MergeSlashStateAttestations combines signatures that independent validators
// made over their own exports. Any disagreement on the signed statement or any
// invalid signature is an error; quorum is checked by VerifySlashStateCheckpoint.
func MergeSlashStateAttestations(
	parts []SlashStateCheckpoint, committee []crypto.ValidatorPubKey, thresholdPPM uint32,
) (SlashStateCheckpoint, error) {
	if len(parts) == 0 {
		return SlashStateCheckpoint{}, fmt.Errorf("slash state checkpoint: no signed exports")
	}
	message, err := SlashStateCheckpointMessage(parts[0], committee, thresholdPPM)
	if err != nil {
		return SlashStateCheckpoint{}, err
	}
	merged := parts[0]
	merged.Attestations = nil
	for _, part := range parts {
		got, err := SlashStateCheckpointMessage(part, committee, thresholdPPM)
		if err != nil || got != message {
			return SlashStateCheckpoint{}, fmt.Errorf("slash state checkpoint: validators exported different state")
		}
		for _, a := range part.Attestations {
			if !slices.ContainsFunc(committee, a.Validator.Equals) || !a.Validator.Verify(message, a.Signature) {
				return SlashStateCheckpoint{}, fmt.Errorf("slash state checkpoint: invalid or unauthorized attestation")
			}
			if !slices.ContainsFunc(merged.Attestations, func(b SlashStateAttestation) bool {
				return b.Validator.Equals(a.Validator)
			}) {
				merged.Attestations = append(merged.Attestations, a)
			}
		}
	}
	slices.SortFunc(merged.Attestations, func(a, b SlashStateAttestation) int {
		return bytes.Compare(a.Validator, b.Validator)
	})
	return merged, nil
}
