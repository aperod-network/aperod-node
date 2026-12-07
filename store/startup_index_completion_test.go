package store

import (
	"encoding/hex"
	"errors"
	"path/filepath"
	"testing"

	"github.com/syndtr/goleveldb/leveldb"

	"github.com/aperod/aperod/crypto"
)

func openIndexCompletionTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "chain.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { checkIndexCompletionDBClose(t, db) })
	return db
}

func checkIndexCompletionDBClose(t *testing.T, db *DB) {
	t.Helper()
	if err := db.Close(); err != nil {
		t.Errorf("close database: %v", err)
	}
}

func TestStartupIndexCompletionPersistsAcrossRestartAndBindsExactTip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain.db")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	tip := crypto.Hash32{1, 2, 3}
	if err := db.PutTip(tip, 42); err != nil {
		t.Fatalf("PutTip: %v", err)
	}
	if err := db.RepairHeightIndex(42, tip); err != nil {
		t.Fatalf("RepairHeightIndex: %v", err)
	}
	if err := db.StoreStartupIndexCompletionAtTip(42, tip); err != nil {
		t.Fatalf("StoreStartupIndexCompletionAtTip: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer checkIndexCompletionDBClose(t, reopened)
	completion, found, err := reopened.LoadStartupIndexCompletion()
	if err != nil {
		t.Fatalf("LoadStartupIndexCompletion: %v", err)
	}
	if !found || !completion.Matches(42, tip) {
		t.Fatalf("completion does not match reopened tip: found=%v completion=%+v", found, completion)
	}
	if completion.Matches(41, tip) || completion.Matches(42, crypto.Hash32{9}) {
		t.Fatalf("completion accepted a different height or hash: %+v", completion)
	}
}

func TestStartupIndexCompletionRejectsWrongCurrentTip(t *testing.T) {
	db := openIndexCompletionTestDB(t)
	current := crypto.Hash32{1}
	if err := db.PutTip(current, 7); err != nil {
		t.Fatalf("PutTip: %v", err)
	}
	if err := db.RepairHeightIndex(7, current); err != nil {
		t.Fatalf("RepairHeightIndex: %v", err)
	}
	if err := db.StoreStartupIndexCompletionAtTip(6, current); err == nil {
		t.Fatal("expected mismatched height to be rejected")
	}
	if err := db.StoreStartupIndexCompletionAtTip(7, crypto.Hash32{2}); err == nil {
		t.Fatal("expected mismatched hash to be rejected")
	}
	if _, found, err := db.LoadStartupIndexCompletion(); err != nil || found {
		t.Fatalf("unexpected completion after rejected writes: found=%v err=%v", found, err)
	}
}

func TestStartupIndexCompletionRejectsTipHeightIndexMismatch(t *testing.T) {
	db := openIndexCompletionTestDB(t)
	current := crypto.Hash32{1}
	if err := db.PutTip(current, 7); err != nil {
		t.Fatalf("PutTip: %v", err)
	}
	if err := db.RepairHeightIndex(7, crypto.Hash32{2}); err != nil {
		t.Fatalf("RepairHeightIndex: %v", err)
	}
	if err := db.StoreStartupIndexCompletionAtTip(7, current); err == nil {
		t.Fatal("expected inconsistent tip height index to be rejected")
	}
	if _, found, err := db.LoadStartupIndexCompletion(); err != nil || found {
		t.Fatalf("inconsistent height index was certified: found=%v err=%v", found, err)
	}
}

func TestAdvanceStartupIndexCompletionRequiresCanonicalParent(t *testing.T) {
	db := openIndexCompletionTestDB(t)
	parent := crypto.Hash32{1}
	block := crypto.Hash32{2}
	if err := db.PutTip(parent, 10); err != nil {
		t.Fatalf("PutTip parent: %v", err)
	}
	if err := db.RepairHeightIndex(10, parent); err != nil {
		t.Fatalf("RepairHeightIndex parent: %v", err)
	}
	if err := db.StoreStartupIndexCompletionAtTip(10, parent); err != nil {
		t.Fatalf("store parent completion: %v", err)
	}
	if err := db.PutTip(block, 11); err != nil {
		t.Fatalf("PutTip block: %v", err)
	}
	if err := db.RepairHeightIndex(11, block); err != nil {
		t.Fatalf("RepairHeightIndex block: %v", err)
	}
	if err := db.AdvanceStartupIndexCompletion(11, block, crypto.Hash32{3}); err == nil {
		t.Fatal("expected wrong parent to be rejected")
	}
	if err := db.AdvanceStartupIndexCompletion(11, block, parent); err != nil {
		t.Fatalf("advance: %v", err)
	}
	completion, found, err := db.LoadStartupIndexCompletion()
	if err != nil || !found || !completion.Matches(11, block) {
		t.Fatalf("advanced completion not persisted: found=%v completion=%+v err=%v",
			found, completion, err)
	}
	if err := db.AdvanceStartupIndexCompletion(11, block, parent); err != nil {
		t.Fatalf("idempotent retry: %v", err)
	}
}

func TestMalformedStartupIndexCompletionFailsClosed(t *testing.T) {
	db := openIndexCompletionTestDB(t)
	if err := db.PutMeta(startupIndexCompletionKey, []byte("partial")); err != nil {
		t.Fatalf("PutMeta: %v", err)
	}
	if _, found, err := db.LoadStartupIndexCompletion(); err == nil || found {
		t.Fatalf("malformed marker was not rejected: found=%v err=%v", found, err)
	}
}

func TestResetStartupDerivedIndexesPreservesCanonicalAndAVMData(t *testing.T) {
	db := openIndexCompletionTestDB(t)
	tip := crypto.Hash32{1, 2, 3}
	blockBytes := []byte("canonical block bytes")
	if err := db.PutRawBlock(tip, 3, blockBytes); err != nil {
		t.Fatalf("PutRawBlock: %v", err)
	}
	if err := db.PutTip(tip, 3); err != nil {
		t.Fatalf("PutTip: %v", err)
	}
	if err := db.db.Put([]byte("a/preserved"), []byte("state"), nil); err != nil {
		t.Fatalf("write AVM state: %v", err)
	}
	txHash := crypto.Hash32{4, 5, 6}
	utxo := &StoredUTXO{
		TxHash:      txHash,
		OutputIndex: 1,
		BlockHeight: 2,
		OneTimePub:  crypto.Point32{1, 2, 3},
	}
	if err := db.PutUTXO(txHash, 1, utxo); err != nil {
		t.Fatalf("PutUTXO: %v", err)
	}
	keyImage := crypto.KeyImage{7, 8, 9}
	if err := db.MarkKeyImageSpent(keyImage); err != nil {
		t.Fatalf("MarkKeyImageSpent: %v", err)
	}
	if err := db.MarkUTXOSpent(txHash, 1); err != nil {
		t.Fatalf("MarkUTXOSpent: %v", err)
	}
	if err := db.PutStakeBlockHeight(2); err != nil {
		t.Fatalf("PutStakeBlockHeight: %v", err)
	}
	txIndexHash := crypto.Hash32{9, 8, 7}
	if err := db.PutTxIdx(txIndexHash, 3, 1); err != nil {
		t.Fatalf("PutTxIdx: %v", err)
	}
	if err := db.StoreTxIdxCompleteHeight(3); err != nil {
		t.Fatalf("StoreTxIdxCompleteHeight: %v", err)
	}
	if err := db.StoreTxTotal(7); err != nil {
		t.Fatalf("StoreTxTotal: %v", err)
	}
	tipHex := hex.EncodeToString(tip[:])
	if err := db.StoreActiveUTXOCount(tipHex, 1); err != nil {
		t.Fatalf("StoreActiveUTXOCount: %v", err)
	}
	if err := db.db.Put(ringSamplingSlotKey(0), utxo.OneTimePub[:], nil); err != nil {
		t.Fatalf("write stale ring slot: %v", err)
	}
	if err := db.db.Put(ringSamplingReverseKey(utxo.OneTimePub), ringSamplingUint(0), nil); err != nil {
		t.Fatalf("write stale ring reverse mapping: %v", err)
	}
	if err := db.db.Put(ringSamplingCountKey, ringSamplingUint(1), nil); err != nil {
		t.Fatalf("write stale ring sampling count: %v", err)
	}
	if err := db.StoreStartupIndexCompletionAtTip(3, tip); err != nil {
		t.Fatalf("StoreStartupIndexCompletionAtTip: %v", err)
	}

	if err := db.ResetStartupDerivedIndexes(); err != nil {
		t.Fatalf("ResetStartupDerivedIndexes: %v", err)
	}
	if got, err := db.GetUTXO(txHash, 1); err != nil || got != nil {
		t.Fatalf("UTXO index remains after reset: got=%+v err=%v", got, err)
	}
	keyImageCount := 0
	if err := db.IterKeyImages(func(crypto.KeyImage) error {
		keyImageCount++
		return nil
	}); err != nil || keyImageCount != 0 {
		t.Fatalf("key-image index remains after reset: count=%d err=%v", keyImageCount, err)
	}
	if count, err := db.SpentUTXOIndexSize(); err != nil || count != 0 {
		t.Fatalf("spent-UTXO index remains after reset: count=%d err=%v", count, err)
	}
	if has, err := db.HasStakeBlockIndex(); err != nil || has {
		t.Fatalf("stake-block index remains after reset: has=%v err=%v", has, err)
	}
	if entry, err := db.LookupTxIdx(txIndexHash); err != nil || entry != nil {
		t.Fatalf("transaction index remains after reset: entry=%+v err=%v", entry, err)
	}
	if height, found, err := db.LoadTxIdxCompleteHeight(); err != nil || found {
		t.Fatalf("transaction-index completion marker remains after reset: height=%d found=%v err=%v", height, found, err)
	}
	if total, err := db.LoadTxTotal(); err != nil || total != 0 {
		t.Fatalf("transaction total remains after reset: total=%d err=%v", total, err)
	}
	if count, found, err := db.LoadActiveUTXOCount(tipHex); err != nil || found {
		t.Fatalf("active UTXO count remains after reset: count=%d found=%v err=%v", count, found, err)
	}
	if got, err := db.LookupRingMember(utxo.OneTimePub); err != nil || got != nil {
		t.Fatalf("ring-member index remains after reset: got=%+v err=%v", got, err)
	}
	for _, key := range [][]byte{
		ringSamplingSlotKey(0),
		ringSamplingReverseKey(utxo.OneTimePub),
		ringSamplingCountKey,
	} {
		if value, err := db.db.Get(key, nil); !errors.Is(err, leveldb.ErrNotFound) {
			t.Fatalf("ring-sampling derived index remains after reset: key=%q value=%x err=%v", key, value, err)
		}
	}
	if _, found, err := db.LoadStartupIndexCompletion(); err != nil || found {
		t.Fatalf("completion marker remains after reset: found=%v err=%v", found, err)
	}

	gotBlock, err := db.GetRawBlockByHeight(3)
	if err != nil || string(gotBlock) != string(blockBytes) {
		t.Fatalf("canonical block was changed: got=%q err=%v", gotBlock, err)
	}
	if gotTip, gotHeight, err := db.GetTip(); err != nil || gotTip != tip || gotHeight != 3 {
		t.Fatalf("canonical tip was changed: tip=%x height=%d err=%v", gotTip, gotHeight, err)
	}
	if state, err := db.db.Get([]byte("a/preserved"), nil); err != nil || string(state) != "state" {
		t.Fatalf("AVM state was changed: state=%q err=%v", state, err)
	}
	if err := db.PutUTXO(txHash, 1, utxo); err != nil {
		t.Fatalf("rebuild UTXO after derived ring-index reset: %v", err)
	}
	if got, err := db.LookupRingMember(utxo.OneTimePub); err != nil || got == nil {
		t.Fatalf("ring-member index did not rebuild after reset: got=%+v err=%v", got, err)
	}
}
