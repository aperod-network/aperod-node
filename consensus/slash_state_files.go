package consensus

// On-disk hand-off between validators: each one writes its own signed export,
// and any party can assemble the quorum archive from them.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/store"
)

const (
	slashExportState      = "state"
	slashExportCheckpoint = "checkpoint.bin"
	slashExportCommittee  = "committee.json"
)

// SlashStateSigner is the validator key used to attest an export.
type SlashStateSigner interface {
	Public() crypto.ValidatorPubKey
	Sign(crypto.Hash32) ([]byte, error)
}

// WriteSlashStateExport serializes a capture taken at activation-1 into the new
// directory dir and signs it when signer belongs to the epoch's committee. A
// directory without checkpoint.bin is incomplete. The capture is not released.
func WriteSlashStateExport(
	dir string, capture *store.SlashStateCapture, activation uint64,
	committee store.FinalityCommitteeSnapshot, signer SlashStateSigner, extraHeights ...uint64,
) error {
	if activation < 2 || capture == nil || capture.Height != activation-1 ||
		committee.Epoch != capture.Height/core.EpochLength {
		return fmt.Errorf("slash state export: capture and committee must be at activation-1")
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return fmt.Errorf("slash state export: create directory (must be absent): %w", err)
	}
	export, err := capture.Export(filepath.Join(dir, slashExportState), extraHeights...)
	if err != nil {
		return err
	}
	checkpoint, err := core.NewSlashStateCheckpoint(
		export.Genesis, activation, export.Height, export.Hash, export.Sections)
	if err != nil {
		return err
	}
	message, err := core.SlashStateCheckpointMessage(checkpoint, committee.Validators, committee.BFTThresholdPPM)
	if err != nil {
		return err
	}
	for _, member := range committee.Validators {
		if signer != nil && member.Equals(signer.Public()) {
			signature, err := signer.Sign(message)
			if err != nil {
				return fmt.Errorf("slash state export: sign: %w", err)
			}
			checkpoint.Attestations = []core.SlashStateAttestation{{Validator: signer.Public(), Signature: signature}}
			break
		}
	}
	raw, err := json.Marshal(committee)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, slashExportCommittee), raw, 0o600); err != nil {
		return err
	}
	encoded, err := checkpoint.MarshalBinary()
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, slashExportCheckpoint+".tmp")
	if err := os.WriteFile(tmp, encoded, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, slashExportCheckpoint))
}

func readSlashExport(dir string) (core.SlashStateCheckpoint, []byte, error) {
	encoded, err := os.ReadFile(filepath.Join(dir, slashExportCheckpoint)) // #nosec G304 -- operator input
	if err != nil {
		return core.SlashStateCheckpoint{}, nil, err
	}
	checkpoint, err := core.DecodeSlashStateCheckpoint(encoded)
	if err != nil {
		return core.SlashStateCheckpoint{}, nil, err
	}
	committee, err := os.ReadFile(filepath.Join(dir, slashExportCommittee)) // #nosec G304 -- operator input
	return checkpoint, committee, err
}

// AssembleSlashStateArchive merges signed exports from independent validators
// into the archive at dest, using the payloads of the first export. It fails
// unless all exports agree and a quorum signed. The committee comes from the
// exports, so a replay must still authenticate it from canonical history.
func AssembleSlashStateArchive(ctx context.Context, dest string, dirs []string) (_ core.SlashStateCheckpoint, err error) {
	var none core.SlashStateCheckpoint
	if len(dirs) == 0 {
		return none, fmt.Errorf("slash state assemble: no exports")
	}
	var parts []core.SlashStateCheckpoint
	var committeeRaw []byte
	for _, dir := range dirs {
		part, raw, err := readSlashExport(dir)
		if err != nil {
			return none, fmt.Errorf("slash state assemble: %s: %w", dir, err)
		}
		if committeeRaw != nil && string(raw) != string(committeeRaw) {
			return none, fmt.Errorf("slash state assemble: exports name different committees")
		}
		committeeRaw = raw
		parts = append(parts, part)
	}
	var committee store.FinalityCommitteeSnapshot
	if err := json.Unmarshal(committeeRaw, &committee); err != nil {
		return none, fmt.Errorf("slash state assemble: committee: %w", err)
	}
	merged, err := core.MergeSlashStateAttestations(parts, committee.Validators, committee.BFTThresholdPPM)
	if err != nil {
		return none, err
	}
	var payloads []store.SlashStateCheckpointPayload
	var files []*os.File
	defer func() {
		for _, file := range files {
			err = errors.Join(err, file.Close())
		}
	}()
	for _, name := range core.SlashStateCheckpointSections() {
		file, err := os.Open(filepath.Join(dirs[0], slashExportState, name+".bin")) // #nosec G304 -- fixed schema names
		if err != nil {
			return none, err
		}
		files = append(files, file)
		info, err := file.Stat()
		if err != nil || info.Size() < 0 {
			return none, fmt.Errorf("slash state assemble: section %s: %v", name, err)
		}
		payloads = append(payloads, store.SlashStateCheckpointPayload{
			Name: name, Size: uint64(info.Size()), Reader: file}) // #nosec G115 -- checked non-negative
	}
	return merged, store.SaveSlashStateCheckpointArchive(ctx, dest, merged, merged.Genesis,
		merged.ActivationHeight, merged.BlockHash, committee.Validators, committee.BFTThresholdPPM, payloads)
}
