package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"sync"
	"testing"

	"github.com/syndtr/goleveldb/leveldb"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

func closeSlashProofDB(t *testing.T, db *DB) {
	t.Helper()
	if err := db.Close(); err != nil && !errors.Is(err, leveldb.ErrClosed) {
		t.Fatal(err)
	}
}

// This deliberately small native-storage fixture tests proof admission and
// persistence, not full sync, independent archive coverage or monetary debit.
func nativeSlashProofFixture(t *testing.T) (string, *DB, core.SlashVoteProof, SlashVoteRules) {
	t.Helper()
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeSlashProofDB(t, db) })
	private, public, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	genesis := core.Block{Header: core.BlockHeader{
		Height: 0, Timestamp: 1, ValidatorPub: public, MerkleRoot: core.MerkleRoot(nil),
	}}
	block := core.Block{Header: core.BlockHeader{
		Height: 100, Timestamp: 2, Round: 100, PrevHash: genesis.Hash(),
		ValidatorPub: public, MerkleRoot: core.MerkleRoot(nil),
	}}
	if err := block.Header.Sign(private); err != nil {
		t.Fatal(err)
	}
	conflicting := core.Block{Header: core.BlockHeader{
		Height: 100, Timestamp: 3, Round: 100, PrevHash: genesis.Hash(),
		ValidatorPub: public, MerkleRoot: core.MerkleRoot(nil),
	}}
	if err := conflicting.Header.Sign(private); err != nil {
		t.Fatal(err)
	}
	for _, b := range []core.Block{genesis, block} {
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.PutRawBlock(b.Hash(), b.Header.Height, raw); err != nil {
			t.Fatal(err)
		}
	}
	conflictingRaw, err := json.Marshal(conflicting)
	if err != nil {
		t.Fatal(err)
	}
	conflictingHash := conflicting.Hash()
	if err := db.putSync(append(append([]byte(nil), prefixBlock...), conflictingHash[:]...), conflictingRaw); err != nil {
		t.Fatal(err)
	}
	if err := db.PutTip(block.Hash(), block.Header.Height); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveFinalityCommitteeSnapshot(FinalityCommitteeSnapshot{
		Version: 1, Epoch: 1, Validators: []crypto.ValidatorPubKey{public}, BFTThresholdPPM: 667000,
	}); err != nil {
		t.Fatal(err)
	}
	proof := core.SlashVoteProof{
		Genesis: genesis.Hash(), Height: block.Header.Height,
		Round: block.Header.Round, Phase: crypto.FinalityVotePhaseCommit,
		BlockHash1: block.Hash(), BlockHash2: conflicting.Hash(),
	}
	copy(proof.Validator[:], public)
	for _, item := range []struct {
		hash crypto.Hash32
		sig  *[64]byte
	}{{proof.BlockHash1, &proof.Signature1}, {proof.BlockHash2, &proof.Signature2}} {
		message, err := crypto.RoundBoundFinalityVoteMessage(
			proof.Genesis, proof.Height, proof.Round, proof.Phase, item.hash,
		)
		if err != nil {
			t.Fatal(err)
		}
		signature, err := private.Sign(message)
		if err != nil {
			t.Fatal(err)
		}
		copy(item.sig[:], signature)
	}
	rules := SlashVoteRules{
		Genesis: genesis.Hash(), ActivationHeight: 100,
		ValidateConflictingCandidate: func(canonical, candidate core.Block) error {
			if candidate.Header.PrevHash != canonical.Header.PrevHash ||
				candidate.Header.ValidatorPub.Hex() != canonical.Header.ValidatorPub.Hex() ||
				candidate.Header.Round != canonical.Header.Round {
				return errors.New("candidate violates historical proposer/parent rules")
			}
			return nil
		},
	}
	if _, err := db.VerifyPendingSlashVoteProof(proof, rules); err != nil {
		t.Fatalf("valid native-storage control failed: %v", err)
	}
	return dir, db, proof, rules
}

func TestPendingSlashVoteProofNativeReopenAndConcurrentDuplicates(t *testing.T) {
	dir, db, proof, rules := nativeSlashProofFixture(t)
	oldTip, oldHeight, err := db.GetTip()
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		ref PendingSlashVoteRef
		err error
	}
	results := make(chan result, 16)
	var group sync.WaitGroup
	for range 16 {
		group.Go(func() {
			ref, err := db.SavePendingSlashVoteProof(proof, rules)
			results <- result{ref, err}
		})
	}
	group.Wait()
	close(results)
	var reference PendingSlashVoteRef
	for result := range results {
		if result.err != nil {
			t.Fatal(result.err)
		}
		if reference == (PendingSlashVoteRef{}) {
			reference = result.ref
		}
		if reference != result.ref {
			t.Fatal("concurrent duplicate created a different reference")
		}
	}
	iterator := db.db.NewIterator(nil, nil)
	entries := 0
	for iterator.Next() {
		if bytes.HasPrefix(iterator.Key(), []byte(pendingSlashVotePrefix)) {
			entries++
		}
	}
	if err := iterator.Error(); err != nil {
		t.Fatal(err)
	}
	iterator.Release()
	if entries != 1 {
		t.Fatalf("one identical proof produced %d journal entries", entries)
	}
	closeSlashProofDB(t, db)
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSlashProofDB(t, reopened)
	verified, err := reopened.LoadPendingSlashVoteProof(reference, rules)
	if err != nil || verified == nil || verified.EventID() != reference.EventID ||
		verified.InclusionHeight() != 101 {
		t.Fatalf("reopened proof = %+v, err=%v", verified, err)
	}
	tip, height, err := reopened.GetTip()
	if err != nil || tip != oldTip || height != oldHeight {
		t.Fatal("pending evidence changed canonical tip")
	}
}

func TestPendingSlashVoteProofNativeFailuresDoNotAuthorize(t *testing.T) {
	dir, db, proof, rules := nativeSlashProofFixture(t)
	invalid := proof
	invalid.Signature1[0] ^= 1
	if ref, err := db.SavePendingSlashVoteProof(invalid, rules); err == nil || ref != (PendingSlashVoteRef{}) {
		t.Fatal("forged proof was saved")
	}
	disabled := rules
	disabled.ActivationHeight = 0
	if ref, err := db.SavePendingSlashVoteProof(proof, disabled); err == nil || ref != (PendingSlashVoteRef{}) {
		t.Fatal("unset fork admitted evidence")
	}
	missingCandidateRules := rules
	missingCandidateRules.ValidateConflictingCandidate = nil
	if ref, err := db.SavePendingSlashVoteProof(proof, missingCandidateRules); err == nil || ref != (PendingSlashVoteRef{}) {
		t.Fatal("proof without complete candidate validation was saved")
	}
	closeSlashProofDB(t, db)
	readonly, err := OpenLPoDAuditReadOnly(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSlashProofDB(t, readonly)
	if _, err := readonly.VerifyPendingSlashVoteProof(proof, rules); err != nil {
		t.Fatal("read-only valid control failed", err)
	}
	if ref, err := readonly.SavePendingSlashVoteProof(proof, rules); err == nil || ref != (PendingSlashVoteRef{}) {
		t.Fatal("failed native write returned a successful reference")
	}
	if ref, err := db.SavePendingSlashVoteProof(proof, rules); err == nil || ref != (PendingSlashVoteRef{}) {
		t.Fatal("closed native DB returned a successful reference")
	}
}

func TestPendingSlashVoteProofRejectsCorruptionAndCurrentContextChanges(t *testing.T) {
	_, db, proof, rules := nativeSlashProofFixture(t)
	ref, err := db.SavePendingSlashVoteProof(proof, rules)
	if err != nil {
		t.Fatal(err)
	}
	wrong := rules
	wrong.Genesis = crypto.HashStr("other-network")
	if value, err := db.LoadPendingSlashVoteProof(ref, wrong); err == nil || value != nil {
		t.Fatal("stored proof was promoted across a network boundary")
	}
	raw, err := db.get(pendingSlashVoteKey(ref))
	if err != nil {
		t.Fatal(err)
	}
	wrongEvent := ref
	wrongEvent.EventID[0] ^= 1
	if err := db.putSync(pendingSlashVoteKey(wrongEvent), raw); err != nil {
		t.Fatal(err)
	}
	if value, err := db.LoadPendingSlashVoteProof(wrongEvent, rules); err == nil || value != nil {
		t.Fatal("stored proof was promoted under another event identity")
	}
	corrupt := append([]byte(nil), raw...)
	corrupt[105] ^= 1
	if err := db.putSync(pendingSlashVoteKey(ref), corrupt); err != nil {
		t.Fatal(err)
	}
	if value, err := db.LoadPendingSlashVoteProof(ref, rules); err == nil || value != nil {
		t.Fatal("content-address corruption returned authenticated evidence")
	}
	if result, err := db.SavePendingSlashVoteProof(proof, rules); err == nil || result != (PendingSlashVoteRef{}) {
		t.Fatal("store silently replaced corrupted immutable evidence")
	}
}

func TestPendingSlashVoteProofNeverFallsBackToLiveOrMissingCommittee(t *testing.T) {
	_, db, proof, rules := nativeSlashProofFixture(t)
	if err := db.del(finalityCommitteeKey(proof.Height / core.EpochLength)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.VerifyPendingSlashVoteProof(proof, rules); err == nil {
		t.Fatal("missing historical committee was silently replaced")
	}
}

func TestPendingSlashVoteProofRequiresStoredCandidateAndFullValidation(t *testing.T) {
	_, db, proof, rules := nativeSlashProofFixture(t)
	rejecting := rules
	rejecting.ValidateConflictingCandidate = func(core.Block, core.Block) error {
		return errors.New("candidate fails historical consensus rules")
	}
	if _, err := db.VerifyPendingSlashVoteProof(proof, rejecting); err == nil {
		t.Fatal("candidate rejected by historical consensus was accepted")
	}
	if ref, err := db.SavePendingSlashVoteProof(proof, rejecting); err == nil ||
		ref != (PendingSlashVoteRef{}) {
		t.Fatal("rejected candidate created a pending evidence reference")
	}
	iterator := db.db.NewIterator(nil, nil)
	for iterator.Next() {
		if bytes.HasPrefix(iterator.Key(), []byte(pendingSlashVotePrefix)) {
			iterator.Release()
			t.Fatal("rejected candidate mutated the pending evidence journal")
		}
	}
	if err := iterator.Error(); err != nil {
		iterator.Release()
		t.Fatal(err)
	}
	iterator.Release()
	conflictingHash := proof.BlockHash2
	if err := db.del(append(append([]byte(nil), prefixBlock...), conflictingHash[:]...)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.VerifyPendingSlashVoteProof(proof, rules); err == nil {
		t.Fatal("missing conflicting block body was silently accepted")
	}
}

func TestPendingSlashVoteProofRejectsCanonicalIndexBodyMismatch(t *testing.T) {
	_, db, proof, rules := nativeSlashProofFixture(t)
	raw, err := db.GetRawBlock(proof.BlockHash1)
	if err != nil {
		t.Fatal(err)
	}
	var body core.Block
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	body.Header.Timestamp++
	raw, err = json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	key := append(append([]byte(nil), prefixBlock...), proof.BlockHash1[:]...)
	if err := db.putSync(key, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := db.VerifyPendingSlashVoteProof(proof, rules); err == nil {
		t.Fatal("mismatched body/index returned authenticated evidence")
	}
}
