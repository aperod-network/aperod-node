package store

import (
	"bytes"
	"encoding/binary"
	"sort"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

func TestSlashStateCheckpointPersistsOnlyCanonicalQuorumCertificate(t *testing.T) {
	db, err := Open(t.TempDir() + "/chain")
	if err != nil {
		t.Fatal(err)
	}
	defer closeStoreTestResource(t, db)

	genesis := crypto.HashStr("state-checkpoint-store-genesis")
	parent := crypto.HashStr("state-checkpoint-store-parent")
	for _, block := range []*StoredBlock{
		{Height: 0, Hash: genesis},
		{Height: 1, Hash: parent, PrevHash: genesis},
	} {
		if err := db.PutBlock(block.Hash, block); err != nil {
			t.Fatal(err)
		}
	}
	var height [8]byte
	binary.LittleEndian.PutUint64(height[:], 1)
	if err := db.PutMetaSync("tip/hash", parent[:]); err != nil {
		t.Fatal(err)
	}
	if err := db.PutMetaSync("tip/height", height[:]); err != nil {
		t.Fatal(err)
	}

	checkpoint, private, committee := storeSlashStateCheckpointFixture(t, genesis, parent, 2)
	if err := db.SaveSlashStateCheckpoint(checkpoint, genesis, 2, committee, 666_667); err != nil {
		t.Fatalf("save valid checkpoint: %v", err)
	}
	loaded, err := db.LoadSlashStateCheckpoint(genesis, 2, committee, 666_667)
	if err != nil || loaded == nil {
		t.Fatalf("load checkpoint: checkpoint=%v err=%v", loaded, err)
	}
	encoded, err := checkpoint.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	loadedBytes, err := loaded.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encoded, loadedBytes) {
		t.Fatal("loaded checkpoint differs from the persisted canonical encoding")
	}

	if err := db.SaveSlashStateCheckpoint(checkpoint, genesis, 2, committee, 666_667); err != nil {
		t.Fatalf("idempotent save rejected: %v", err)
	}
	otherCheckpoint := cloneStoreSlashCheckpoint(checkpoint)
	otherCheckpoint.Sections[0].Digest = crypto.HashStr("different-state")
	otherCheckpoint.StateRoot, err = core.ComputeSlashStateRoot(otherCheckpoint.Sections)
	if err != nil {
		t.Fatal(err)
	}
	message, err := core.SlashStateCheckpointMessage(otherCheckpoint, committee, 666_667)
	if err != nil {
		t.Fatal(err)
	}
	otherCheckpoint.Attestations = nil
	for i := 0; i < 3; i++ {
		signature, err := private[i].Sign(message)
		if err != nil {
			t.Fatal(err)
		}
		otherCheckpoint.Attestations = append(otherCheckpoint.Attestations, core.SlashStateAttestation{
			Validator: append(crypto.ValidatorPubKey(nil), committee[i]...),
			Signature: signature,
		})
	}
	if err := db.SaveSlashStateCheckpoint(otherCheckpoint, genesis, 2, committee, 666_667); err == nil {
		t.Fatal("conflicting quorum-certified state was allowed to replace the immutable checkpoint")
	}

	_, wrongCommittee := storeSlashStateCheckpointKeys(t)
	if _, err := db.LoadSlashStateCheckpoint(genesis, 2, wrongCommittee, 666_667); err == nil {
		t.Fatal("checkpoint loaded under an unrelated committee")
	}

	replacement := crypto.HashStr("different-canonical-parent")
	if err := db.PutBlock(replacement, &StoredBlock{Height: 1, Hash: replacement, PrevHash: genesis}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.LoadSlashStateCheckpoint(genesis, 2, committee, 666_667); err == nil {
		t.Fatal("checkpoint survived canonical parent replacement")
	}
}

func TestSlashStateCheckpointRejectsMissingOrUnanchoredHistory(t *testing.T) {
	db, err := Open(t.TempDir() + "/chain")
	if err != nil {
		t.Fatal(err)
	}
	defer closeStoreTestResource(t, db)

	genesis := crypto.HashStr("state-checkpoint-missing-genesis")
	parent := crypto.HashStr("state-checkpoint-missing-parent")
	checkpoint, _, committee := storeSlashStateCheckpointFixture(t, genesis, parent, 2)
	if err := db.SaveSlashStateCheckpoint(checkpoint, genesis, 2, committee, 666_667); err == nil {
		t.Fatal("checkpoint without canonical history was accepted")
	}

	for _, block := range []*StoredBlock{
		{Height: 0, Hash: genesis},
		{Height: 1, Hash: parent, PrevHash: genesis},
	} {
		if err := db.PutBlock(block.Hash, block); err != nil {
			t.Fatal(err)
		}
	}
	var height [8]byte
	binary.LittleEndian.PutUint64(height[:], 1)
	if err := db.PutMetaSync("tip/hash", parent[:]); err != nil {
		t.Fatal(err)
	}
	if err := db.PutMetaSync("tip/height", height[:]); err != nil {
		t.Fatal(err)
	}

	otherGenesis := crypto.HashStr("not-the-checkpoint-genesis")
	if err := db.SaveSlashStateCheckpoint(checkpoint, otherGenesis, 2, committee, 666_667); err == nil {
		t.Fatal("checkpoint with a mismatched expected genesis was accepted")
	}
	if err := db.SaveSlashStateCheckpoint(checkpoint, genesis, 3, committee, 666_667); err == nil {
		t.Fatal("checkpoint with a mismatched activation height was accepted")
	}
	if loaded, err := db.LoadSlashStateCheckpoint(genesis, 2, committee, 666_667); err != nil || loaded != nil {
		t.Fatalf("missing checkpoint should return nil without error: loaded=%v err=%v", loaded, err)
	}
}

func storeSlashStateCheckpointFixture(
	t *testing.T,
	genesis, parent crypto.Hash32,
	activation uint64,
) (core.SlashStateCheckpoint, []crypto.ValidatorPrivKey, []crypto.ValidatorPubKey) {
	t.Helper()
	private, committee := storeSlashStateCheckpointKeys(t)
	sections := make([]core.SlashStateSection, 0, len(core.SlashStateCheckpointSections()))
	for _, name := range core.SlashStateCheckpointSections() {
		digest, err := core.SlashStateSectionDigest(name, []byte("test state "+name))
		if err != nil {
			t.Fatal(err)
		}
		sections = append(sections, core.SlashStateSection{Name: name, Digest: digest})
	}
	root, err := core.ComputeSlashStateRoot(sections)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := core.SlashStateCheckpoint{
		Version:          core.SlashStateCheckpointVersion,
		Genesis:          genesis,
		ActivationHeight: activation,
		Height:           activation - 1,
		BlockHash:        parent,
		StateRoot:        root,
		Sections:         sections,
	}
	message, err := core.SlashStateCheckpointMessage(checkpoint, committee, 666_667)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		signature, err := private[i].Sign(message)
		if err != nil {
			t.Fatal(err)
		}
		checkpoint.Attestations = append(checkpoint.Attestations, core.SlashStateAttestation{
			Validator: append(crypto.ValidatorPubKey(nil), committee[i]...),
			Signature: signature,
		})
	}
	return checkpoint, private, committee
}

func storeSlashStateCheckpointKeys(t *testing.T) ([]crypto.ValidatorPrivKey, []crypto.ValidatorPubKey) {
	t.Helper()
	private := make([]crypto.ValidatorPrivKey, 4)
	public := make([]crypto.ValidatorPubKey, 4)
	for i := range private {
		var err error
		private[i], public[i], err = crypto.GenerateValidatorKey()
		if err != nil {
			t.Fatal(err)
		}
	}
	order := []int{0, 1, 2, 3}
	sort.Slice(order, func(i, j int) bool {
		return bytes.Compare(public[order[i]], public[order[j]]) < 0
	})
	sortedPrivate := make([]crypto.ValidatorPrivKey, 4)
	sortedPublic := make([]crypto.ValidatorPubKey, 4)
	for i, source := range order {
		sortedPrivate[i] = private[source]
		sortedPublic[i] = public[source]
	}
	return sortedPrivate, sortedPublic
}

func cloneStoreSlashCheckpoint(checkpoint core.SlashStateCheckpoint) core.SlashStateCheckpoint {
	copyOf := checkpoint
	copyOf.Sections = append([]core.SlashStateSection(nil), checkpoint.Sections...)
	copyOf.Attestations = make([]core.SlashStateAttestation, len(checkpoint.Attestations))
	for i, attestation := range checkpoint.Attestations {
		copyOf.Attestations[i] = core.SlashStateAttestation{
			Validator: append(crypto.ValidatorPubKey(nil), attestation.Validator...),
			Signature: append([]byte(nil), attestation.Signature...),
		}
	}
	return copyOf
}
