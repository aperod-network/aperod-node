package store

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sync"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

// Native-storage fixture only; this is not a funded replay or debit test.
func nativeSlashBlockFixture(t *testing.T) (string, *DB, core.SlashBlockProof, SlashBlockRules) {
	t.Helper()
	dir, db, proof, rules, _ := nativeSlashBlockFixtureWithKey(t)
	return dir, db, proof, rules
}

func nativeSlashBlockFixtureWithKey(t *testing.T) (string, *DB, core.SlashBlockProof, SlashBlockRules, crypto.ValidatorPrivKey) {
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
	blocks := make([]core.Block, 3)
	for i := range blocks {
		blocks[i].Header = core.BlockHeader{
			Height: uint64(i), Timestamp: int64(i + 1), Round: uint32(i),
			ValidatorPub: public, MerkleRoot: core.MerkleRoot(nil),
		}
		if i > 0 {
			blocks[i].Header.PrevHash = blocks[i-1].Hash()
		}
		if err := blocks[i].Header.Sign(private); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(blocks[i])
		if err != nil {
			t.Fatal(err)
		}
		if err := db.PutRawBlock(blocks[i].Hash(), uint64(i), raw); err != nil {
			t.Fatal(err)
		}
	}
	conflicting := blocks[2]
	conflicting.Header.Timestamp++
	if err := conflicting.Header.Sign(private); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(conflicting)
	if err != nil {
		t.Fatal(err)
	}
	hash := conflicting.Hash()
	if err := db.putSync(append(append([]byte(nil), prefixBlock...), hash[:]...), raw); err != nil {
		t.Fatal(err)
	}
	if err := db.PutTip(blocks[2].Hash(), 2); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveFinalityCommitteeSnapshot(FinalityCommitteeSnapshot{
		Version: 1, Epoch: 0, Validators: []crypto.ValidatorPubKey{public}, BFTThresholdPPM: 667000,
	}); err != nil {
		t.Fatal(err)
	}
	proof := core.SlashBlockProof{First: blocks[2].Header, Second: conflicting.Header}
	rules := SlashBlockRules{
		Genesis: blocks[0].Hash(), ActivationHeight: 2, Retention: core.SlashBlockUntilCollateralReturn,
		// Native-storage control, not proof of funded collateral. The
		// production callback must restore authenticated collateral state.
		ValidateRetainedCollateral: func(hash crypto.Hash32, height uint64, validator crypto.ValidatorPubKey, offense uint64) error {
			if hash != blocks[2].Hash() || height != 2 || offense != 2 || !bytes.Equal(validator, public) {
				return fmt.Errorf("wrong retained collateral state")
			}
			return nil
		},
		ValidateCandidate: func(parent, candidate core.Block) error {
			if parent.Hash() != candidate.Header.PrevHash ||
				parent.Header.Height+1 != candidate.Header.Height ||
				!bytes.Equal(candidate.Header.ValidatorPub, public) {
				return fmt.Errorf("wrong fixture parent or proposer")
			}
			return nil
		},
	}
	if _, err := db.VerifyPendingSlashBlockProof(proof, rules); err != nil {
		t.Fatalf("signed native-storage control failed: %v", err)
	}
	return dir, db, proof, rules, private
}

func TestPendingSlashBlockProofLoadsChunkedCandidateBodyFromCanonicalCarrier(t *testing.T) {
	_, db, proof, rules, private := nativeSlashBlockFixtureWithKey(t)
	conflictingHash := proof.Second.Hash()
	if err := db.del(append(append([]byte(nil), prefixBlock...), conflictingHash[:]...)); err != nil {
		t.Fatal(err)
	}
	candidate := core.Block{Header: proof.Second}
	evidenceID, err := core.SlashBlockEventID(rules.Genesis, proof.First.Height, proof.First.ValidatorPub)
	if err != nil {
		t.Fatal(err)
	}
	chunks, err := core.SplitSlashBranchBody(evidenceID, candidate)
	if err != nil {
		t.Fatal(err)
	}
	carriers := make([]core.Transaction, len(chunks))
	for i := range chunks {
		raw, err := chunks[i].MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		carriers[i] = core.Transaction{Version: core.TxVersionSlashEvidenceChunk, Extra: raw}
	}
	parentHash, parentHeight, err := db.GetTip()
	if err != nil || parentHeight != 2 {
		t.Fatalf("unexpected pre-carrier tip: height=%d err=%v", parentHeight, err)
	}
	parentRaw, err := db.GetRawBlock(parentHash)
	if err != nil {
		t.Fatal(err)
	}
	var parent core.Block
	if err := json.Unmarshal(parentRaw, &parent); err != nil {
		t.Fatal(err)
	}
	carrier := slashBodySignedBlock(t, parentHeight+1, parentHash, private, proof.First.ValidatorPub, carriers)
	commitSlashBodyBlock(t, db, carrier)

	rules.ValidateRetainedCollateral = func(hash crypto.Hash32, height uint64, validator crypto.ValidatorPubKey, offense uint64) error {
		if hash != carrier.Hash() || height != 3 || offense != 2 ||
			!bytes.Equal(validator, proof.First.ValidatorPub) {
			return fmt.Errorf("wrong retained collateral state at chunk-carrier parent")
		}
		return nil
	}
	if _, err := db.VerifyPendingSlashBlockProof(proof, rules); err != nil {
		t.Fatalf("chunk-carried candidate body did not verify: %v", err)
	}
}

func slashBlockDBImage(t *testing.T, db *DB, excludeEvidence ...bool) []byte {
	t.Helper()
	var image bytes.Buffer
	iter := db.db.NewIterator(nil, nil)
	defer iter.Release()
	for iter.Next() {
		if len(excludeEvidence) > 0 && excludeEvidence[0] &&
			bytes.HasPrefix(iter.Key(), []byte(pendingSlashBlockPrefix)) {
			continue
		}
		fmt.Fprintf(&image, "%d:", len(iter.Key()))
		image.Write(iter.Key())
		fmt.Fprintf(&image, "%d:", len(iter.Value()))
		image.Write(iter.Value())
	}
	if err := iter.Error(); err != nil {
		t.Fatal(err)
	}
	return image.Bytes()
}

func TestPendingSlashBlockProofNativeReopenReadOnly(t *testing.T) {
	dir, db, proof, rules := nativeSlashBlockFixture(t)
	before := slashBlockDBImage(t, db)
	first, err := db.VerifyPendingSlashBlockProof(proof, rules)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, slashBlockDBImage(t, db)) {
		t.Fatal("proof verification changed storage")
	}
	closeSlashProofDB(t, db)
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSlashProofDB(t, reopened)
	again, err := reopened.VerifyPendingSlashBlockProof(proof, rules)
	if err != nil || again.EventID() != first.EventID() ||
		again.InclusionHeight() != first.InclusionHeight() {
		t.Fatalf("reopened history did not authenticate the same offense: %v", err)
	}
	if !bytes.Equal(before, slashBlockDBImage(t, reopened)) {
		t.Fatal("proof verification after reopen changed storage")
	}
}

func TestPendingSlashBlockProofRejectsMissingOrInvalidHistory(t *testing.T) {
	tests := []struct {
		name   string
		change func(*testing.T, *DB, *core.SlashBlockProof, *SlashBlockRules)
	}{
		{"wrong-genesis", func(_ *testing.T, _ *DB, _ *core.SlashBlockProof, r *SlashBlockRules) { r.Genesis[0] ^= 1 }},
		{"disabled", func(_ *testing.T, _ *DB, _ *core.SlashBlockProof, r *SlashBlockRules) { r.ActivationHeight = 0 }},
		{"no-retention", func(_ *testing.T, _ *DB, _ *core.SlashBlockProof, r *SlashBlockRules) { r.Retention = 0 }},
		{"no-retention-validator", func(_ *testing.T, _ *DB, _ *core.SlashBlockProof, r *SlashBlockRules) {
			r.ValidateRetainedCollateral = nil
		}},
		{"no-full-validator", func(_ *testing.T, _ *DB, _ *core.SlashBlockProof, r *SlashBlockRules) { r.ValidateCandidate = nil }},
		{"rejected-branch", func(_ *testing.T, _ *DB, _ *core.SlashBlockProof, r *SlashBlockRules) {
			r.ValidateCandidate = func(_, _ core.Block) error { return fmt.Errorf("invalid historical branch") }
		}},
		{"parent-index", func(t *testing.T, db *DB, _ *core.SlashBlockProof, _ *SlashBlockRules) {
			if err := db.putSync(heightKey(1), make([]byte, 32)); err != nil {
				t.Fatal(err)
			}
		}},
		{"canonical-body", func(t *testing.T, db *DB, p *core.SlashBlockProof, _ *SlashBlockRules) {
			hash := p.First.Hash()
			if err := db.putSync(append(append([]byte(nil), prefixBlock...), hash[:]...), []byte("{}")); err != nil {
				t.Fatal(err)
			}
		}},
		{"conflicting-body", func(t *testing.T, db *DB, p *core.SlashBlockProof, _ *SlashBlockRules) {
			hash := p.Second.Hash()
			if err := db.putSync(append(append([]byte(nil), prefixBlock...), hash[:]...), []byte("{}")); err != nil {
				t.Fatal(err)
			}
		}},
		{"malformed-committee", func(t *testing.T, db *DB, _ *core.SlashBlockProof, _ *SlashBlockRules) {
			if err := db.putSync(finalityCommitteeKey(0), []byte("{}")); err != nil {
				t.Fatal(err)
			}
		}},
		{"noncanonical-tip", func(t *testing.T, db *DB, _ *core.SlashBlockProof, _ *SlashBlockRules) {
			if err := db.PutTip(crypto.HashStr("unindexed-tip"), 2); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, db, p, rules := nativeSlashBlockFixture(t)
			tt.change(t, db, &p, &rules)
			before := slashBlockDBImage(t, db)
			got, err := db.VerifyPendingSlashBlockProof(p, rules)
			if err == nil || got.EventID() != (crypto.Hash32{}) {
				t.Fatal("invalid history authorized evidence")
			}
			if !bytes.Equal(before, slashBlockDBImage(t, db)) {
				t.Fatal("rejected evidence changed storage")
			}
		})
	}
}

func TestPendingSlashBlockProofPinsBothBranchesToOneSnapshot(t *testing.T) {
	_, db, p, rules := nativeSlashBlockFixture(t)
	validate := rules.ValidateCandidate
	calls := 0
	rules.ValidateCandidate = func(parent, candidate core.Block) error {
		calls++
		if calls == 1 {
			// Simulate an independent writer changing the durable parent while
			// verification holds an older immutable LevelDB snapshot.
			hash := parent.Hash()
			if err := db.putSync(append(append([]byte(nil), prefixBlock...), hash[:]...), []byte("{}")); err != nil {
				return err
			}
		}
		return validate(parent, candidate)
	}
	if _, err := db.VerifyPendingSlashBlockProof(p, rules); err != nil || calls != 2 {
		t.Fatalf("mixed storage generations during branch verification: calls=%d err=%v", calls, err)
	}
	if _, err := db.VerifyPendingSlashBlockProof(p, rules); err == nil {
		t.Fatal("new verification trusted a parent corrupted after the previous snapshot")
	}
}

func TestPendingSlashBlockProofClosedDBFailsWithoutAuthorization(t *testing.T) {
	_, db, p, rules := nativeSlashBlockFixture(t)
	closeSlashProofDB(t, db)
	got, err := db.VerifyPendingSlashBlockProof(p, rules)
	if err == nil || got.EventID() != (crypto.Hash32{}) {
		t.Fatal("closed storage authorized evidence")
	}
}

func TestPendingSlashBlockProofJournalDuplicatesAndReopen(t *testing.T) {
	dir, db, p, rules := nativeSlashBlockFixture(t)
	before := slashBlockDBImage(t, db)
	type outcome struct {
		ref PendingSlashBlockRef
		err error
	}
	results := make(chan outcome, 12)
	var group sync.WaitGroup
	for i := 0; i < cap(results); i++ {
		group.Go(func() {
			ref, err := db.SavePendingSlashBlockProof(p, rules)
			results <- outcome{ref: ref, err: err}
		})
	}
	group.Wait()
	close(results)
	var ref PendingSlashBlockRef
	for result := range results {
		if result.err != nil {
			t.Fatal(result.err)
		}
		if ref == (PendingSlashBlockRef{}) {
			ref = result.ref
		}
		if result.ref != ref {
			t.Fatal("concurrent duplicates produced different references")
		}
	}
	reversed, err := db.SavePendingSlashBlockProof(core.SlashBlockProof{First: p.Second, Second: p.First}, rules)
	if err != nil || reversed != ref {
		t.Fatalf("reversed proof created a different journal entry: %v", err)
	}
	iter := db.db.NewIterator(nil, nil)
	count := 0
	for iter.Next() {
		if bytes.HasPrefix(iter.Key(), []byte(pendingSlashBlockPrefix)) {
			count++
		}
	}
	iterErr := iter.Error()
	iter.Release()
	if iterErr != nil || count != 1 {
		t.Fatalf("pending evidence entries=%d error=%v, want one", count, iterErr)
	}
	if !bytes.Equal(before, slashBlockDBImage(t, db, true)) {
		t.Fatal("pending evidence changed canonical or monetary storage")
	}
	closeSlashProofDB(t, db)
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSlashProofDB(t, reopened)
	loaded, err := reopened.LoadPendingSlashBlockProof(ref, rules)
	if err != nil || loaded == nil || loaded.EventID() != ref.EventID {
		t.Fatalf("journal evidence did not survive a real database reopen: %v", err)
	}
	rules.ActivationHeight = 0
	if got, err := reopened.LoadPendingSlashBlockProof(ref, rules); err == nil || got != nil {
		t.Fatal("previously saved evidence bypassed disabled rules on reload")
	}
}

// This tests native journal policy revalidation and parent binding. The
// collateral callback is a boundary control, not a canonical monetary release.
func TestPendingSlashBlockProofRetainsOldEvidenceButRechecksCurrentParentAfterReopen(t *testing.T) {
	dir, db, proof, rules, private := nativeSlashBlockFixtureWithKey(t)
	ref, err := db.SavePendingSlashBlockProof(proof, rules)
	if err != nil {
		t.Fatal(err)
	}
	parent := proof.First.Hash()
	for height := uint64(3); height <= 1103; height++ {
		block := core.Block{Header: core.BlockHeader{
			Height: height, Round: uint32(height), Timestamp: int64(height + 1),
			PrevHash: parent, ValidatorPub: private.Public(), MerkleRoot: core.MerkleRoot(nil),
		}}
		if err := block.Header.Sign(private); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(block)
		if err != nil {
			t.Fatal(err)
		}
		parent = block.Hash()
		if err := db.PutRawBlock(parent, height, raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.PutTip(parent, 1103); err != nil {
		t.Fatal(err)
	}
	closeSlashProofDB(t, db)
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSlashProofDB(t, reopened)
	before := slashBlockDBImage(t, reopened)
	if result, err := reopened.LoadPendingSlashBlockProof(ref, rules); err == nil || result != nil {
		t.Fatal("stored evidence reused the obsolete parent-2 collateral view")
	}
	rules.ValidateRetainedCollateral = func(hash crypto.Hash32, height uint64, validator crypto.ValidatorPubKey, offense uint64) error {
		if hash != parent || height != 1103 || !bytes.Equal(validator, private.Public()) || offense != 2 {
			return fmt.Errorf("wrong immutable inclusion state")
		}
		return nil
	}
	verified, err := reopened.LoadPendingSlashBlockProof(ref, rules)
	if err != nil || verified == nil || verified.InclusionHeight() != 1104 ||
		verified.InclusionParentHash() != parent || verified.EventID() != ref.EventID {
		t.Fatalf("evidence expired by age alone or lost parent binding: %v", err)
	}
	rules.ValidateRetainedCollateral = func(crypto.Hash32, uint64, crypto.ValidatorPubKey, uint64) error {
		return fmt.Errorf("current collateral no longer retained")
	}
	if result, err := reopened.LoadPendingSlashBlockProof(ref, rules); err == nil || result != nil {
		t.Fatal("pending journal overrode rejection by current collateral state")
	}
	if !bytes.Equal(before, slashBlockDBImage(t, reopened)) {
		t.Fatal("retention checks changed journal, canonical history or monetary data")
	}
}

func TestPendingSlashBlockProofJournalRefusesInvalidAndCorruptEvidence(t *testing.T) {
	_, db, p, rules := nativeSlashBlockFixture(t)
	before := slashBlockDBImage(t, db)
	reject := rules
	reject.ValidateCandidate = func(_, _ core.Block) error { return fmt.Errorf("invalid branch") }
	if ref, err := db.SavePendingSlashBlockProof(p, reject); err == nil ||
		ref != (PendingSlashBlockRef{}) {
		t.Fatal("rejected candidate created a pending proof")
	}
	if !bytes.Equal(before, slashBlockDBImage(t, db)) {
		t.Fatal("rejected candidate changed storage")
	}
	ref, err := db.SavePendingSlashBlockProof(p, rules)
	if err != nil {
		t.Fatal(err)
	}
	forgedRef := ref
	forgedRef.EventID[0] ^= 1
	raw, err := db.get(pendingSlashBlockKey(ref))
	if err != nil {
		t.Fatal(err)
	}
	// Place valid content at a wrong event key: content hashes alone are not
	// sufficient to establish the identity of the authenticated offense.
	if err := db.putSync(pendingSlashBlockKey(forgedRef), raw); err != nil {
		t.Fatal(err)
	}
	if got, err := db.LoadPendingSlashBlockProof(forgedRef, rules); err == nil || got != nil {
		t.Fatal("journal lookup trusted a forged event identity")
	}
	raw[len(raw)-1] ^= 1
	if err := db.putSync(pendingSlashBlockKey(ref), raw); err != nil {
		t.Fatal(err)
	}
	if got, err := db.LoadPendingSlashBlockProof(ref, rules); err == nil || got != nil {
		t.Fatal("journal lookup trusted corrupt evidence")
	}
	if got, err := db.SavePendingSlashBlockProof(p, rules); err == nil ||
		got != (PendingSlashBlockRef{}) {
		t.Fatal("journal store overwrote corrupt immutable evidence")
	}
}
