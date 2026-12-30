package store

import (
	"fmt"

	"github.com/syndtr/goleveldb/leveldb/util"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

const slashHeaderEvidencePrefix = "meta/slash-header-evidence/v1/"

// SlashHeaderVerifier returns a cheap, header-only equivocation detector. It
// reads canonical parent hashes and the epoch committee, but does not replay
// candidate bodies and cannot authorize monetary settlement.
func (d *DB) SlashHeaderVerifier(
	genesis crypto.Hash32, activation uint64, fork *core.ValidatorAuthorityFork,
) func(core.SlashBlockProof, uint64) (core.VerifiedSlashBlockProof, error) {
	return func(proof core.SlashBlockProof, inclusion uint64) (core.VerifiedSlashBlockProof, error) {
		var empty core.VerifiedSlashBlockProof
		if proof.First.Height == 0 || inclusion == 0 {
			return empty, fmt.Errorf("slash header evidence: nonzero heights required")
		}
		parent, err := d.GetBlockHashByHeight(proof.First.Height - 1)
		if err != nil {
			return empty, err
		}
		inclusionParent, err := d.GetBlockHashByHeight(inclusion - 1)
		if err != nil {
			return empty, err
		}
		committee, err := d.LoadFinalityCommitteeSnapshot(proof.First.Height / core.EpochLength)
		if err != nil || committee == nil {
			return empty, fmt.Errorf("slash header evidence: historical committee unavailable: %v", err)
		}
		return core.VerifySlashHeaderProof(proof, core.SlashHeaderContext{
			Genesis: genesis, ActivationHeight: activation, InclusionHeight: inclusion,
			ParentHash: parent, InclusionParentHash: inclusionParent,
			Committee: committee.Validators, AuthorityFork: fork,
		})
	}
}

// SaveSlashHeaderEvidence durably keeps one proof per offense. It is a
// candidate for inclusion, not a debit; inclusion verifies it again.
func (d *DB) SaveSlashHeaderEvidence(eventID crypto.Hash32, proof core.SlashBlockProof) error {
	raw, err := proof.MarshalBinary()
	if err != nil {
		return err
	}
	key := append([]byte(slashHeaderEvidencePrefix), eventID[:]...)
	prior, err := d.get(key)
	if err != nil || prior != nil {
		return err
	}
	return d.putSync(key, raw)
}

// ListSlashHeaderEvidence returns saved proofs keyed by offense, in key order.
func (d *DB) ListSlashHeaderEvidence() (ids []crypto.Hash32, proofs []core.SlashBlockProof, err error) {
	iter := d.db.NewIterator(util.BytesPrefix([]byte(slashHeaderEvidencePrefix)), nil)
	defer iter.Release()
	for iter.Next() {
		var id crypto.Hash32
		if len(iter.Key()) != len(slashHeaderEvidencePrefix)+len(id) {
			return nil, nil, fmt.Errorf("slash header evidence: malformed key")
		}
		copy(id[:], iter.Key()[len(slashHeaderEvidencePrefix):])
		proof, err := core.DecodeSlashBlockProof(iter.Value())
		if err != nil {
			return nil, nil, err
		}
		ids, proofs = append(ids, id), append(proofs, proof)
	}
	return ids, proofs, iter.Error()
}
