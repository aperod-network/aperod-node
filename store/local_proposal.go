package store

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

const localProposalBytes = 1 + 32 + 8 + 32 + 32 + 32

// LocalProposalReservation is a signing-safety fence, not proof that a block
// was signed, valid, broadcast or committed. It must never be rolled back with
// a failed canonical block. Restoring an older database does NOT restore the
// right to sign over a height; operator recovery needs independent signer state.
type LocalProposalReservation struct {
	Genesis   crypto.Hash32
	Height    uint64
	Validator [32]byte
	Authority [32]byte
	BlockHash crypto.Hash32
}

func localProposalKey(validator crypto.ValidatorPubKey) []byte {
	return append([]byte("consensus/local_proposal/v1/"), validator...)
}

func (r LocalProposalReservation) encode() ([]byte, error) {
	if r.Genesis == (crypto.Hash32{}) || r.Height == 0 || r.BlockHash == (crypto.Hash32{}) {
		return nil, fmt.Errorf("local proposal: nonzero genesis, height and hash required")
	}
	if err := crypto.ValidateValidatorPublicKey(r.Validator[:]); err != nil {
		return nil, fmt.Errorf("local proposal identity: %w", err)
	}
	if err := crypto.ValidateValidatorPublicKey(r.Authority[:]); err != nil {
		return nil, fmt.Errorf("local proposal authority: %w", err)
	}
	raw := make([]byte, localProposalBytes)
	raw[0] = 1
	copy(raw[1:33], r.Genesis[:])
	binary.BigEndian.PutUint64(raw[33:41], r.Height)
	copy(raw[41:73], r.Validator[:])
	copy(raw[73:105], r.Authority[:])
	copy(raw[105:137], r.BlockHash[:])
	return raw, nil
}

func decodeLocalProposal(raw []byte) (*LocalProposalReservation, error) {
	if len(raw) != localProposalBytes || raw[0] != 1 {
		return nil, fmt.Errorf("local proposal: corrupt reservation size or version")
	}
	var r LocalProposalReservation
	copy(r.Genesis[:], raw[1:33])
	r.Height = binary.BigEndian.Uint64(raw[33:41])
	copy(r.Validator[:], raw[41:73])
	copy(r.Authority[:], raw[73:105])
	copy(r.BlockHash[:], raw[105:137])
	if _, err := r.encode(); err != nil {
		return nil, err
	}
	return &r, nil
}

// LoadLocalProposal reads the last durable reservation for a collateral
// identity. The record is strictly decoded, including its key binding.
func (d *DB) LoadLocalProposal(validator crypto.ValidatorPubKey) (*LocalProposalReservation, error) {
	if err := crypto.ValidateValidatorPublicKey(validator); err != nil {
		return nil, fmt.Errorf("local proposal identity: %w", err)
	}
	raw, err := d.get(localProposalKey(validator))
	if err != nil || raw == nil {
		return nil, err
	}
	prior, err := decodeLocalProposal(raw)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(prior.Validator[:], validator) {
		return nil, fmt.Errorf("local proposal: reservation identity differs from key")
	}
	return prior, nil
}

// ReserveLocalProposal fsyncs BEFORE the private key signs. At one height only
// the exact same header and authority may be retried, including after restart.
// A different round/timestamp/parent is a different header, not a fresh slot.
// This is local signer protection only: it neither changes peer validity nor
// authorizes slashing. Caller supplies canonical chain/authority context.
func (d *DB) ReserveLocalProposal(genesis crypto.Hash32, header core.BlockHeader,
	authority crypto.ValidatorPubKey) error {
	if len(header.Signature) != 0 || header.PrevHash == (crypto.Hash32{}) ||
		len(header.ValidatorPub) != 32 || len(authority) != 32 {
		return fmt.Errorf("local proposal: unsigned non-genesis header and exact keys required")
	}
	r := LocalProposalReservation{Genesis: genesis, Height: header.Height, BlockHash: header.Hash()}
	copy(r.Validator[:], header.ValidatorPub)
	copy(r.Authority[:], authority)
	raw, err := r.encode()
	if err != nil {
		return err
	}
	d.proposalMu.Lock()
	defer d.proposalMu.Unlock()
	prior, err := d.LoadLocalProposal(header.ValidatorPub)
	if err != nil {
		return err
	}
	if prior != nil {
		if prior.Genesis != r.Genesis || r.Height < prior.Height {
			return fmt.Errorf("local proposal: chain change or signing height regression")
		}
		if r.Height == prior.Height {
			previous, err := prior.encode()
			if err != nil {
				return err
			}
			if !bytes.Equal(previous, raw) {
				return fmt.Errorf("local proposal: conflicting reservation at height %d", r.Height)
			}
			return nil
		}
	}
	return d.putSync(localProposalKey(header.ValidatorPub), raw)
}
