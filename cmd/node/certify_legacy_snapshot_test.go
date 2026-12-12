package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/store"
)

func seedTestDBWithTip(t *testing.T, dataDir string, height uint64) (*store.DB, crypto.Hash32, string) {
	t.Helper()
	db, err := store.Open(filepath.Join(dataDir, "chain.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	blk := &core.Block{
		Header: core.BlockHeader{
			Height:    height,
			Timestamp: time.Now().UnixNano(),
		},
	}
	blkHash := blk.Hash()
	raw, err := json.Marshal(blk)
	if err != nil {
		t.Fatalf("marshal block: %v", err)
	}
	if err := db.PutRawBlock(blkHash, height, raw); err != nil {
		t.Fatalf("put raw block: %v", err)
	}
	if err := db.PutTip(blkHash, height); err != nil {
		t.Fatalf("put tip: %v", err)
	}
	return db, blkHash, fmt.Sprintf("%x", blkHash[:])
}

func makeLegacySnapshot(height uint64, hashHex string, utxo *core.UTXO, includeValidator bool) startupSnapshot {
	utxos := core.NewUTXOSet()
	if utxo != nil {
		utxos.Add(utxo)
	}
	reg := core.NewValidatorRegistry()
	if includeValidator {
		vpub := make(crypto.ValidatorPubKey, 32)
		vpub[0] = 0x42
		reg.InitFromGenesis([]crypto.ValidatorPubKey{vpub}, 1_000_000_000_000)
	}
	return startupSnapshot{
		Version:               snapVersion,
		TipHeight:             height,
		TipHashHex:            hashHex,
		IndexCompletion:       nil, // legacy snapshot: no index completion proof
		RegistryReplayVersion: 0,   // legacy snapshot: unversioned registry replay
		TxTotal:               123,
		SavedAt:               time.Now().Add(-2 * time.Minute),
		UTXOs:                 utxos.TakeSnapshotView(),
		Registry:              reg.TakeSnapshot(),
	}
}

func TestCertifyLegacyStartupSnapshot_SuccessAndIdempotent(t *testing.T) {
	dataDir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	const tipHeight = uint64(4476371)

	db, tipHash, tipHashHex := seedTestDBWithTip(t, dataDir, tipHeight)

	txHash := crypto.Hash32{0x11, 0x22}
	diskCommit := crypto.Commitment{0xaa}
	staleMemCommit := crypto.Commitment{0xbb}
	if err := db.PutUTXO(txHash, 0, &store.StoredUTXO{
		TxHash:       txHash,
		OutputIndex:  0,
		OneTimePub:   crypto.Point32{0x33},
		TxPubKey:     crypto.Point32{0x44},
		AmountCommit: diskCommit,
		BlockHeight:  100,
	}); err != nil {
		t.Fatalf("put disk utxo: %v", err)
	}
	if err := db.StoreActiveUTXOCount(tipHashHex, 1); err != nil {
		t.Fatalf("save last active utxos: %v", err)
	}

	legacy := makeLegacySnapshot(tipHeight, tipHashHex, &core.UTXO{
		TxHash:       txHash,
		OutputIndex:  0,
		OneTimePub:   crypto.Point32{0x33},
		TxPubKey:     crypto.Point32{0x44},
		AmountCommit: staleMemCommit, // deliberately divergent from disk store
		BlockHeight:  100,
	}, true)
	if err := saveStartupSnapshot(dataDir, legacy); err != nil {
		t.Fatalf("save legacy snapshot: %v", err)
	}

	// Before certification, fail-closed loader must reject the legacy snapshot.
	if _, _, err := tryLoadStartupSnapshotWithIndexProof(dataDir, tipHeight, tipHashHex, false, log); err == nil {
		t.Fatal("expected fail-closed loader to reject uncertified legacy snapshot")
	}

	// Run explicit certification.
	if err := certifyLegacyStartupSnapshot(dataDir, db, tipHeight, tipHash, 5.0, false, log); err != nil {
		t.Fatalf("certifyLegacyStartupSnapshot failed: %v", err)
	}

	// Verify LevelDB marker persisted and matches exact tip.
	marker, found, err := db.LoadStartupIndexCompletion()
	if err != nil || !found || !marker.Matches(tipHeight, tipHash) {
		t.Fatalf("expected valid completion marker at tip, got found=%v marker=%+v err=%v", found, marker, err)
	}

	// Verify fail-closed loader now accepts the snapshot, has current registry version,
	// and reconciled the divergent AmountCommit from the disk store.
	loaded, relaxed, err := tryLoadStartupSnapshotWithIndexProof(dataDir, tipHeight, tipHashHex, true, log)
	if err != nil {
		t.Fatalf("tryLoadStartupSnapshotWithIndexProof after certification: %v", err)
	}
	if relaxed {
		t.Fatal("expected exact-hash load, not relaxed")
	}
	if !startupSnapshotHasCurrentRegistryReplay(*loaded) {
		t.Fatalf("expected RegistryReplayVersion=%d, got %d", startupRegistryReplayVersion, loaded.RegistryReplayVersion)
	}
	if len(loaded.UTXOs.ActiveUTXOs) != 1 || loaded.UTXOs.ActiveUTXOs[0].AmountCommit != diskCommit {
		t.Fatalf("expected reconciled disk AmountCommit %x, got %+v", diskCommit, loaded.UTXOs.ActiveUTXOs)
	}

	// Verify idempotency on second run.
	if err := certifyLegacyStartupSnapshot(dataDir, db, tipHeight, tipHash, 5.0, false, log); err != nil {
		t.Fatalf("second (idempotent) certifyLegacyStartupSnapshot failed: %v", err)
	}
}

func TestCertifyLegacyStartupSnapshot_RejectsMissingSnapshot(t *testing.T) {
	dataDir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, tipHash, _ := seedTestDBWithTip(t, dataDir, 500)

	if err := certifyLegacyStartupSnapshot(dataDir, db, 500, tipHash, 5.0, false, log); err == nil {
		t.Fatal("expected error when no snapshot exists")
	}
	if _, found, err := db.LoadStartupIndexCompletion(); err != nil || found {
		t.Fatalf("marker must not be written on failure: found=%v err=%v", found, err)
	}
}

func TestCertifyLegacyStartupSnapshot_RejectsEmptyRegistry(t *testing.T) {
	dataDir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, tipHash, tipHashHex := seedTestDBWithTip(t, dataDir, 500)

	legacy := makeLegacySnapshot(500, tipHashHex, nil, false)
	if err := saveStartupSnapshot(dataDir, legacy); err != nil {
		t.Fatalf("save legacy snapshot: %v", err)
	}
	if err := certifyLegacyStartupSnapshot(dataDir, db, 500, tipHash, 5.0, false, log); err == nil {
		t.Fatal("expected error when snapshot validator registry is empty")
	}
	if _, found, err := db.LoadStartupIndexCompletion(); err != nil || found {
		t.Fatalf("marker must not be written on empty-registry failure: found=%v err=%v", found, err)
	}
}

func TestCertifyLegacyStartupSnapshot_RejectsUTXOCountDivergence(t *testing.T) {
	dataDir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	db, tipHash, tipHashHex := seedTestDBWithTip(t, dataDir, 500)

	// Record 1000 expected active UTXOs in DB, while snapshot has only 1.
	if err := db.StoreActiveUTXOCount(tipHashHex, 1000); err != nil {
		t.Fatalf("save last active utxos: %v", err)
	}
	legacy := makeLegacySnapshot(500, tipHashHex, &core.UTXO{
		TxHash:      crypto.Hash32{0x01},
		OutputIndex: 0,
		BlockHeight: 10,
	}, true)
	if err := saveStartupSnapshot(dataDir, legacy); err != nil {
		t.Fatalf("save legacy snapshot: %v", err)
	}
	if err := certifyLegacyStartupSnapshot(dataDir, db, 500, tipHash, 5.0, false, log); err == nil {
		t.Fatal("expected error when snapshot UTXO count diverges beyond tolerance")
	}
	if _, found, err := db.LoadStartupIndexCompletion(); err != nil || found {
		t.Fatalf("marker must not be written on UTXO count divergence: found=%v err=%v", found, err)
	}
}
