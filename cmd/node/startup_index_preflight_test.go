package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/store"
)

func TestPreflightStartupIndexResetPreservesExistingIndexesOnGap(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "chain.db"))
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer deferCloseStartupTestResource(t, "database", db)

	for _, height := range []uint64{0, 2} {
		block := &core.Block{Header: core.BlockHeader{Height: height}}
		raw, err := json.Marshal(block)
		if err != nil {
			t.Fatalf("marshal block at %d: %v", height, err)
		}
		if err := db.PutRawBlock(block.Hash(), height, raw); err != nil {
			t.Fatalf("store block at %d: %v", height, err)
		}
	}
	if err := db.StoreTxIdxCompleteHeight(2); err != nil {
		t.Fatalf("store legacy transaction-index marker: %v", err)
	}

	err = preflightStartupIndexReset(db, 2)
	if err == nil || !strings.Contains(err.Error(), "first height 1") {
		t.Fatalf("preflight error = %v, want missing height 1", err)
	}
	height, found, err := db.LoadTxIdxCompleteHeight()
	if err != nil || !found || height != 2 {
		t.Fatalf("preflight changed legacy marker: found=%v height=%d err=%v", found, height, err)
	}
}

func TestPreflightStartupIndexResetPreservesDanglingIndexes(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "chain.db"))
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer deferCloseStartupTestResource(t, "database", db)

	for height := uint64(0); height <= 1; height++ {
		block := &core.Block{Header: core.BlockHeader{Height: height}}
		raw, err := json.Marshal(block)
		if err != nil {
			t.Fatalf("marshal block at %d: %v", height, err)
		}
		if err := db.PutRawBlock(block.Hash(), height, raw); err != nil {
			t.Fatalf("store block at %d: %v", height, err)
		}
	}
	if err := db.StoreTxIdxCompleteHeight(1); err != nil {
		t.Fatalf("store legacy transaction-index marker: %v", err)
	}
	if err := db.RepairHeightIndex(1, crypto.Hash32{0xff}); err != nil {
		t.Fatalf("create dangling height-index entry: %v", err)
	}

	err = preflightStartupIndexReset(db, 1)
	if err == nil || !strings.Contains(err.Error(), "first height 1") {
		t.Fatalf("preflight error = %v, want dangling height 1", err)
	}
	height, found, err := db.LoadTxIdxCompleteHeight()
	if err != nil || !found || height != 1 {
		t.Fatalf("preflight changed legacy marker: found=%v height=%d err=%v", found, height, err)
	}
}

func TestCurrentMainnetCopyPreflightPreservesLegacyIndexes(t *testing.T) {
	dataDir := os.Getenv("APEROD_INDEX_REHEARSAL_DATA_DIR")
	if dataDir == "" {
		t.Skip("set APEROD_INDEX_REHEARSAL_DATA_DIR to an isolated copy")
	}
	if err := validateIsolatedIndexRehearsalDir(dataDir); err != nil {
		t.Fatalf("refusing to inspect a non-isolated clone: %v", err)
	}

	manifestBytes, err := os.ReadFile(filepath.Join(dataDir, "manifest.json"))
	if err != nil {
		t.Fatalf("read checkpoint manifest: %v", err)
	}
	var manifest startupIndexRehearsalManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil || !manifest.Success {
		t.Fatalf("invalid checkpoint manifest: success=%v err=%v", manifest.Success, err)
	}

	dbPath := filepath.Join(dataDir, "chain.db")
	db, err := store.OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("open isolated checkpoint read-only: %v", err)
	}
	defer func() {
		if db != nil {
			_ = db.Close()
		}
	}()

	type preservedState struct {
		tipHash              crypto.Hash32
		tipHeight            uint64
		completion           store.StartupIndexCompletion
		completionFound      bool
		txIndexHeight        uint64
		txIndexFound         bool
		activeUTXOCount      int
		activeUTXOCountFound bool
		hasStakeBlockIndex   bool
		keyImageCount        int
		keyImageDigest       [32]byte
	}
	readState := func(db *store.DB) (preservedState, error) {
		var state preservedState
		var err error
		state.tipHash, state.tipHeight, err = db.GetTip()
		if err != nil {
			return state, err
		}
		state.completion, state.completionFound, err = db.LoadStartupIndexCompletion()
		if err != nil {
			return state, err
		}
		state.txIndexHeight, state.txIndexFound, err = db.LoadTxIdxCompleteHeight()
		if err != nil {
			return state, err
		}
		state.activeUTXOCount, state.activeUTXOCountFound, err = db.LoadActiveUTXOCount(manifest.TipHash)
		if err != nil {
			return state, err
		}
		state.hasStakeBlockIndex, err = db.HasStakeBlockIndex()
		if err != nil {
			return state, err
		}
		digest := sha256.New()
		if err := db.IterKeyImages(func(keyImage crypto.KeyImage) error {
			state.keyImageCount++
			_, err := digest.Write(keyImage[:])
			return err
		}); err != nil {
			return state, err
		}
		copy(state.keyImageDigest[:], digest.Sum(nil))
		return state, nil
	}

	stateBefore, err := readState(db)
	if err != nil {
		t.Fatalf("read checkpoint index state: %v", err)
	}
	if stateBefore.tipHeight != manifest.TipHeight || hex.EncodeToString(stateBefore.tipHash[:]) != manifest.TipHash {
		t.Fatalf("checkpoint tip does not match manifest")
	}

	preflightErr := preflightStartupIndexReset(db, stateBefore.tipHeight)
	if preflightErr == nil || !strings.Contains(preflightErr.Error(), "first height 924790") {
		t.Fatalf("preflight error = %v, want missing canonical height 924790", preflightErr)
	}

	if err := db.Close(); err != nil {
		t.Fatalf("close isolated checkpoint after failed preflight: %v", err)
	}
	db = nil

	db, err = store.OpenReadOnly(dbPath)
	if err != nil {
		t.Fatalf("reopen isolated checkpoint after failed preflight: %v", err)
	}
	stateAfter, err := readState(db)
	if err != nil {
		t.Fatalf("read checkpoint index state after restart: %v", err)
	}
	if stateAfter != stateBefore {
		t.Fatalf("failed preflight changed durable state across restart:\nbefore=%+v\nafter=%+v",
			stateBefore, stateAfter)
	}
}
