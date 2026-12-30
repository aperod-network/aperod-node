package store

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/aperod/aperod/crypto"
)

func TestBindSlashReplayArchiveActivationIsFutureAndImmutable(t *testing.T) {
	db, err := Open(t.TempDir() + "/chain")
	if err != nil {
		t.Fatal(err)
	}
	defer closeStoreTestResource(t, db)

	if err := db.BindSlashReplayArchiveActivation(0); err != nil {
		t.Fatalf("zero activation before binding: %v", err)
	}
	if err := db.PutTip(crypto.HashStr("tip"), 100); err != nil {
		t.Fatal(err)
	}
	if err := db.BindSlashReplayArchiveActivation(101); err == nil {
		t.Fatal("activation at the next block was accepted without a future checkpoint")
	}
	if err := db.BindSlashReplayArchiveActivation(102); err != nil {
		t.Fatalf("bind future activation: %v", err)
	}
	if err := db.PutTip(crypto.HashStr("later-tip"), 105); err != nil {
		t.Fatal(err)
	}
	if err := db.BindSlashReplayArchiveActivation(102); err != nil {
		t.Fatalf("same durable activation after tip advances: %v", err)
	}
	if err := db.BindSlashReplayArchiveActivation(103); err == nil {
		t.Fatal("conflicting activation was accepted")
	}
	if err := db.BindSlashReplayArchiveActivation(0); err == nil {
		t.Fatal("bound activation was disabled")
	}
}

func TestPruneBlocksOlderThanRetainsSlashReplayCheckpointAndBodies(t *testing.T) {
	db, err := Open(t.TempDir() + "/chain")
	if err != nil {
		t.Fatal(err)
	}
	defer closeStoreTestResource(t, db)

	hashes := make([]crypto.Hash32, 8)
	for height := uint64(1); height <= 7; height++ {
		hashes[height] = putSlashReplayArchiveTestBlock(t, db, height)
	}
	var activation [8]byte
	binary.LittleEndian.PutUint64(activation[:], 5)
	if err := db.PutMetaSync(slashReplayArchiveActivationMetaKey, activation[:]); err != nil {
		t.Fatal(err)
	}

	pruned, err := db.PruneBlocksOlderThan(8)
	if err != nil {
		t.Fatalf("prune with replay archive: %v", err)
	}
	if pruned != 3 {
		t.Fatalf("pruned %d blocks, want only heights 1 through 3 before checkpoint 4", pruned)
	}
	for height := uint64(4); height <= 7; height++ {
		raw, err := db.GetRawBlock(hashes[height])
		if err != nil {
			t.Fatalf("read retained block %d: %v", height, err)
		}
		var block StoredBlock
		if err := json.Unmarshal(raw, &block); err != nil {
			t.Fatalf("decode retained block %d: %v", height, err)
		}
		if len(block.TxData) == 0 {
			t.Fatalf("checkpoint-or-newer block %d lost its body", height)
		}
	}
}

func TestPruneBlocksOlderThanFailsClosedAfterCrossingSlashReplayCheckpoint(t *testing.T) {
	db, err := Open(t.TempDir() + "/chain")
	if err != nil {
		t.Fatal(err)
	}
	defer closeStoreTestResource(t, db)

	var activation [8]byte
	binary.LittleEndian.PutUint64(activation[:], 5)
	if err := db.PutMetaSync(slashReplayArchiveActivationMetaKey, activation[:]); err != nil {
		t.Fatal(err)
	}
	var cursor [8]byte
	binary.LittleEndian.PutUint64(cursor[:], 4)
	if err := db.PutMetaSync("prune_cursor", cursor[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := db.PruneBlocksOlderThan(4); err == nil {
		t.Fatal("pruning silently accepted a cursor at the protected checkpoint")
	}
}

func putSlashReplayArchiveTestBlock(t *testing.T, db *DB, height uint64) crypto.Hash32 {
	t.Helper()
	hash := crypto.HashStr(fmt.Sprintf("slash-replay-%d", height))
	block := &StoredBlock{
		Height: height,
		Hash:   hash,
		TxData: []json.RawMessage{json.RawMessage(fmt.Sprintf(`{"height":%d}`, height))},
	}
	if err := db.PutBlock(hash, block); err != nil {
		t.Fatalf("write block %d: %v", height, err)
	}
	return hash
}
