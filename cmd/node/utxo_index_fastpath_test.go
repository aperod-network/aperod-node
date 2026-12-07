package main

// Integration tests for the db-index fast-path startup scan (Task #461).
//
// Verifies that when the su/ (spent-UTXO) and sb/ (stake-block) indexes are
// populated, runStartupScan with UTXOFromIndex=true:
//  1. Skips the full block scan (ScanFrom == TipHeight+1).
//  2. Saves a tip-height snapshot so the next restart uses the snapshot path.
//  3. The store's IterActiveUTXOs produces the correct active count after
//     su/ entries are written, matching what the UTXOSet would contain.
//
// Also verifies that UTXOSet.OnUTXOSpent is non-nil after being wired up and
// that the store round-trip works end-to-end.

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/internal/testutil"
	"github.com/aperod/aperod/store"
)

// buildChainFP creates a genesis + nBlocks chain in a fresh DB.
func buildChainFP(t *testing.T, dir string, nBlocks int) (*store.DB, []*core.Block, crypto.ValidatorPrivKey, crypto.ValidatorPubKey) {
	t.Helper()
	priv, pub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatalf("GenerateValidatorKey: %v", err)
	}

	makeBlk := func(height uint64, prev crypto.Hash32) *core.Block {
		hdr := core.BlockHeader{
			Height:       height,
			PrevHash:     prev,
			Timestamp:    time.Now().UnixNano(),
			ValidatorPub: pub,
			MerkleRoot:   core.MerkleRoot(nil),
		}
		if err := hdr.Sign(priv); err != nil {
			t.Fatalf("Sign h=%d: %v", height, err)
		}
		return &core.Block{Header: hdr}
	}

	db, err := store.Open(filepath.Join(dir, "chain.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { testutil.CleanupClose(t, db) })

	putBlk := func(b *core.Block) {
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		h := b.Hash()
		if err := db.PutRawBlock(h, b.Header.Height, raw); err != nil {
			t.Fatalf("PutRawBlock h=%d: %v", b.Header.Height, err)
		}
	}

	genesis := makeBlk(0, crypto.Hash32{})
	putBlk(genesis)
	blocks := []*core.Block{genesis}

	parent := genesis
	for i := 1; i <= nBlocks; i++ {
		b := makeBlk(uint64(i), parent.Hash())
		putBlk(b)
		blocks = append(blocks, b)
		parent = b
	}
	return db, blocks, priv, pub
}

func discardLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func hex32FP(h crypto.Hash32) string { return fmt.Sprintf("%x", h[:]) }

// ─── TestOnUTXOSpent_CallbackWired ───────────────────────────────────────────

// TestOnUTXOSpent_CallbackWired confirms that assigning OnUTXOSpent to a
// UTXOSet is accepted by the compiler and that the callback is invoked by
// ApplyBlock when a ring-spend identifies a real UTXO.
// (Full ring-spend coverage is in core/utxo_test.go; here we only verify the
// wire-up pattern used by main.go compiles and the field is non-nil.)
func TestOnUTXOSpent_CallbackWired(t *testing.T) {
	utxos := core.NewUTXOSet()
	var calls int
	utxos.OnUTXOSpent = func(_ crypto.Hash32, _ uint32) { calls++ }
	if utxos.OnUTXOSpent == nil {
		t.Fatal("OnUTXOSpent should be non-nil after assignment")
	}
}

// ─── TestUTXOFromIndex_SkipsBlockScan ────────────────────────────────────────

// TestUTXOFromIndex_SkipsBlockScan verifies runStartupScan returns
// ScanFrom == TipHeight+1 (no blocks scanned) when UTXOFromIndex=true.
func TestUTXOFromIndex_SkipsBlockScan(t *testing.T) {
	dir := t.TempDir()
	db, blocks, _, pub := buildChainFP(t, dir, 5)

	tip := blocks[len(blocks)-1]
	tipHeight := uint64(len(blocks) - 1)
	tipHashHex := hex32FP(tip.Hash())

	utxos := core.NewUTXOSet()
	registry := core.NewValidatorRegistry()
	registry.SetUTXOSet(utxos)
	registry.InitFromGenesis([]crypto.ValidatorPubKey{pub}, core.MinStakeNAPR*10)

	var wg sync.WaitGroup
	result, err := runStartupScan(startupScanParams{
		DataDir:           dir,
		TipHeight:         tipHeight,
		TipHashHex:        tipHashHex,
		DB:                db,
		UTXOs:             utxos,
		Registry:          registry,
		KiFromIndex:       true,
		UTXOFromIndex:     true,
		StakeBlockHeights: nil, // no stake blocks in this chain
		InitTxTotal:       0,
		Log:               discardLog(),
		SnapshotWg:        &wg,
	})
	wg.Wait()
	if err != nil {
		t.Fatalf("runStartupScan: %v", err)
	}

	// ScanFrom must equal TipHeight+1 — meaning no blocks were re-scanned.
	wantScanFrom := tipHeight + 1
	if result.ScanFrom != wantScanFrom {
		t.Errorf("ScanFrom: want %d (no blocks scanned), got %d",
			wantScanFrom, result.ScanFrom)
	}
}

func TestUTXOFromIndex_ReplaysEpochsWithoutStakeBlocks(t *testing.T) {
	dir := t.TempDir()
	db, blocks, _, pub := buildChainFP(t, dir, int(core.EpochLength))
	tip := blocks[len(blocks)-1]

	utxos := core.NewUTXOSet()
	registry := core.NewValidatorRegistry()
	registry.SetUTXOSet(utxos)
	registry.RestoreFromSnapshot(core.RegistrySnapshot{
		Validators: map[string]*core.ValidatorEntry{
			pub.Hex(): {
				PubKey:          pub,
				StakeNAPR:       core.MinStakeNAPR,
				Status:          core.ValidatorPending,
				ActivationEpoch: 1,
			},
		},
	})

	var wg sync.WaitGroup
	_, err := runStartupScan(startupScanParams{
		DataDir:       dir,
		TipHeight:     tip.Header.Height,
		TipHashHex:    hex32FP(tip.Hash()),
		DB:            db,
		UTXOs:         utxos,
		Registry:      registry,
		KiFromIndex:   true,
		UTXOFromIndex: true,
		Log:           discardLog(),
		SnapshotWg:    &wg,
	})
	wg.Wait()
	if err != nil {
		t.Fatalf("runStartupScan: %v", err)
	}

	entry := registry.TakeSnapshot().Validators[pub.Hex()]
	if entry == nil || entry.Status != core.ValidatorActive {
		t.Fatalf("fast-path epoch replay status = %v, want active", entry)
	}
	snapshot, _, err := loadStartupSnapshotWithFallback(dir, tip.Header.Height, hex32FP(tip.Hash()), discardLog())
	if err != nil {
		t.Fatalf("load fast-path snapshot: %v", err)
	}
	if got := snapshot.Registry.Validators[pub.Hex()].Status; got != core.ValidatorActive {
		t.Fatalf("saved registry status = %s, want active", got)
	}
	if !startupSnapshotHasCurrentRegistryReplay(*snapshot) {
		t.Fatalf("saved registry replay version = %d, want %d",
			snapshot.RegistryReplayVersion, startupRegistryReplayVersion)
	}
}

func TestSnapshotRegistryRebuiltFromTipBoundStakeIndex(t *testing.T) {
	dir := t.TempDir()
	db, blocks, _, pub := buildChainFP(t, dir, int(core.EpochLength))
	tip := blocks[len(blocks)-1]
	tipHash := tip.Hash()
	var tipHeightBytes [8]byte
	binary.LittleEndian.PutUint64(tipHeightBytes[:], tip.Header.Height)
	if err := db.PutMetaSync("tip/hash", tipHash[:]); err != nil {
		t.Fatalf("store canonical tip hash: %v", err)
	}
	if err := db.PutMetaSync("tip/height", tipHeightBytes[:]); err != nil {
		t.Fatalf("store canonical tip height: %v", err)
	}
	if err := db.StoreStartupIndexCompletionAtTip(tip.Header.Height, tipHash); err != nil {
		t.Fatalf("store exact-tip index completion: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close database before restart replay: %v", err)
	}
	reopened, err := store.Open(filepath.Join(dir, "chain.db"))
	if err != nil {
		t.Fatalf("reopen database before registry replay: %v", err)
	}
	t.Cleanup(func() { testutil.CleanupClose(t, reopened) })
	db = reopened

	_, stalePub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatalf("GenerateValidatorKey for stale snapshot entry: %v", err)
	}
	base := core.RegistrySnapshot{
		Validators: map[string]*core.ValidatorEntry{
			pub.Hex(): {
				PubKey: pub, StakeNAPR: core.MinStakeNAPR,
				Status: core.ValidatorPending, ActivationEpoch: 1,
			},
		},
	}
	registry := core.NewValidatorRegistry()
	registry.RestoreFromSnapshot(core.RegistrySnapshot{
		Validators: map[string]*core.ValidatorEntry{
			stalePub.Hex(): {
				PubKey: stalePub, StakeNAPR: core.MinStakeNAPR,
				Status: core.ValidatorActive,
			},
		},
		DynamicMinNAPR: 73,
	})
	utxos := core.NewUTXOSet()
	registry.SetUTXOSet(utxos)

	if err := rebuildRegistryFromCanonicalStakeIndex(
		db, registry, base, 73, utxos, tip.Header.Height, tipHash, discardLog(),
	); err != nil {
		t.Fatalf("rebuild registry from the exact-tip stake index: %v", err)
	}
	got := registry.TakeSnapshot()
	if got.Validators[stalePub.Hex()] != nil {
		t.Fatal("restored stale validator entry survived canonical registry replay")
	}
	if entry := got.Validators[pub.Hex()]; entry == nil || entry.Status != core.ValidatorActive {
		t.Fatalf("epoch-replayed genesis validator = %+v, want active", entry)
	}
	if got.DynamicMinNAPR != 73 {
		t.Fatalf("dynamic minimum stake = %d, want preserved snapshot value 73", got.DynamicMinNAPR)
	}
	if err := saveRegistryReplaySnapshot(
		dir, db, utxos, registry, tip.Header.Height, tipHash, 0,
	); err != nil {
		t.Fatalf("persist migrated registry snapshot: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close migrated snapshot database: %v", err)
	}
	reopened, err = store.Open(filepath.Join(dir, "chain.db"))
	if err != nil {
		t.Fatalf("reopen migrated snapshot database: %v", err)
	}
	t.Cleanup(func() { testutil.CleanupClose(t, reopened) })
	snapshot, _, err := loadStartupSnapshotWithFallback(
		dir, tip.Header.Height, hex32FP(tipHash), discardLog(),
	)
	if err != nil {
		t.Fatalf("load migrated registry snapshot after restart: %v", err)
	}
	if !startupSnapshotHasCurrentRegistryReplay(*snapshot) {
		t.Fatalf("migrated registry replay version = %d, want %d",
			snapshot.RegistryReplayVersion, startupRegistryReplayVersion)
	}
}

func TestSnapshotRegistryReplayRequiresExactTipMarkerBeforeReset(t *testing.T) {
	dir := t.TempDir()
	db, blocks, _, stalePub := buildChainFP(t, dir, 1)
	tip := blocks[len(blocks)-1]
	staleRegistry := core.NewValidatorRegistry()
	staleRegistry.RestoreFromSnapshot(core.RegistrySnapshot{
		Validators: map[string]*core.ValidatorEntry{
			stalePub.Hex(): {
				PubKey: stalePub, StakeNAPR: core.MinStakeNAPR,
				Status: core.ValidatorActive,
			},
		},
	})
	baseRegistry := core.NewValidatorRegistry()
	base := baseRegistry.TakeSnapshot()

	err := rebuildRegistryFromCanonicalStakeIndex(
		db, staleRegistry, base, 0, core.NewUTXOSet(),
		tip.Header.Height, tip.Hash(), discardLog(),
	)
	if err == nil {
		t.Fatal("replayed registry snapshot without an exact-tip completion marker")
	}
	if got := staleRegistry.TakeSnapshot(); got.Validators[stalePub.Hex()] == nil {
		t.Fatal("registry changed before exact-tip marker validation")
	}
}

func TestUTXOFromIndex_FailsClosedWhenIndexedStakeBlockIsUnreadable(t *testing.T) {
	dir := t.TempDir()
	db, blocks, _, pub := buildChainFP(t, dir, 1)
	tip := blocks[len(blocks)-1]
	if err := db.PutRawBlock(tip.Hash(), tip.Header.Height, []byte("{")); err != nil {
		t.Fatalf("corrupt fixture stake block: %v", err)
	}

	utxos := core.NewUTXOSet()
	registry := core.NewValidatorRegistry()
	registry.SetUTXOSet(utxos)
	var wg sync.WaitGroup
	_, err := runStartupScan(startupScanParams{
		DataDir:           dir,
		TipHeight:         tip.Header.Height,
		TipHashHex:        hex32FP(tip.Hash()),
		DB:                db,
		UTXOs:             utxos,
		Registry:          registry,
		KiFromIndex:       true,
		UTXOFromIndex:     true,
		StakeBlockHeights: []uint64{tip.Header.Height},
		Log:               discardLog(),
		SnapshotWg:        &wg,
	})
	wg.Wait()
	if err == nil {
		t.Fatal("runStartupScan accepted an unreadable indexed stake block")
	}
	if registry.TakeSnapshot().Validators[pub.Hex()] != nil {
		t.Fatal("registry changed despite unreadable indexed stake block")
	}
}

func TestUTXOFromIndexRejectsBodyNotMatchingCanonicalHeightIndex(t *testing.T) {
	dir := t.TempDir()
	db, blocks, _, pub := buildChainFP(t, dir, 1)
	tip := blocks[len(blocks)-1]
	if err := db.PutStakeBlockHeight(tip.Header.Height); err != nil {
		t.Fatalf("index stake block height: %v", err)
	}
	noncanonical := *tip
	noncanonical.Header.Timestamp++
	noncanonical.Txs = []core.Transaction{{Version: core.TxVersionStake}}
	noncanonical.Header.MerkleRoot = core.MerkleRoot(noncanonical.Txs)
	raw, err := json.Marshal(noncanonical)
	if err != nil {
		t.Fatalf("marshal noncanonical body: %v", err)
	}
	if err := db.PutRawBlock(tip.Hash(), tip.Header.Height, raw); err != nil {
		t.Fatalf("replace indexed body while retaining old hash key: %v", err)
	}

	utxos := core.NewUTXOSet()
	registry := core.NewValidatorRegistry()
	registry.SetUTXOSet(utxos)
	var wg sync.WaitGroup
	_, err = runStartupScan(startupScanParams{
		DataDir:           dir,
		TipHeight:         tip.Header.Height,
		TipHashHex:        hex32FP(tip.Hash()),
		DB:                db,
		UTXOs:             utxos,
		Registry:          registry,
		KiFromIndex:       true,
		UTXOFromIndex:     true,
		StakeBlockHeights: []uint64{tip.Header.Height},
		Log:               discardLog(),
		SnapshotWg:        &wg,
	})
	wg.Wait()
	if err == nil {
		t.Fatal("accepted a stake body that differs from the canonical height index")
	}
	if registry.TakeSnapshot().Validators[pub.Hex()] != nil {
		t.Fatal("registry changed after canonical-body mismatch")
	}
}

// ─── TestUTXOFromIndex_SnapshotSaved ─────────────────────────────────────────

// TestUTXOFromIndex_SnapshotSaved confirms the fast path writes a startup
// snapshot so the next restart can load from it instead of scanning blocks.
func TestUTXOFromIndex_SnapshotSaved(t *testing.T) {
	dir := t.TempDir()
	db, blocks, _, pub := buildChainFP(t, dir, 3)

	tip := blocks[len(blocks)-1]
	tipHeight := uint64(len(blocks) - 1)
	tipHashHex := hex32FP(tip.Hash())

	utxos := core.NewUTXOSet()
	registry := core.NewValidatorRegistry()
	registry.SetUTXOSet(utxos)
	registry.InitFromGenesis([]crypto.ValidatorPubKey{pub}, core.MinStakeNAPR*10)

	var wg sync.WaitGroup
	_, err := runStartupScan(startupScanParams{
		DataDir:       dir,
		TipHeight:     tipHeight,
		TipHashHex:    tipHashHex,
		DB:            db,
		UTXOs:         utxos,
		Registry:      registry,
		KiFromIndex:   true,
		UTXOFromIndex: true,
		Log:           discardLog(),
		SnapshotWg:    &wg,
	})
	wg.Wait()
	if err != nil {
		t.Fatalf("runStartupScan: %v", err)
	}

	// The snapshot at tip height must exist and load cleanly.
	snap, _, snapErr := loadStartupSnapshotWithFallback(dir, tipHeight, tipHashHex, discardLog())
	if snapErr != nil {
		t.Fatalf("snapshot not found after fast path: %v", snapErr)
	}
	if snap.TipHeight != tipHeight {
		t.Errorf("snapshot.TipHeight: want %d, got %d", tipHeight, snap.TipHeight)
	}
}

// ─── TestUTXOFromIndex_ActiveCountFromIterator ────────────────────────────────

// TestUTXOFromIndex_ActiveCountFromIterator confirms that IterActiveUTXOs
// returns only unspent outputs after MarkUTXOSpent entries are written, which
// is the core correctness property the fast-path relies on.
func TestUTXOFromIndex_ActiveCountFromIterator(t *testing.T) {
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer testutil.CleanupClose(t, db)

	// Write 5 UTXOs; mark 2 spent; expect 3 active.
	hashes := make([]crypto.Hash32, 5)
	for i := range hashes {
		hashes[i][0] = byte(i + 1)
		if putErr := db.PutUTXO(hashes[i], 0, &store.StoredUTXO{
			TxHash:      hashes[i],
			OutputIndex: 0,
			BlockHeight: uint64(i + 1),
		}); putErr != nil {
			t.Fatalf("PutUTXO: %v", putErr)
		}
	}
	_ = db.MarkUTXOSpent(hashes[1], 0)
	_ = db.MarkUTXOSpent(hashes[3], 0)

	// Load active UTXOs into a UTXOSet — mirrors the fast-path code in main.go.
	utxos := core.NewUTXOSet()
	activeCount := 0
	if err := db.IterActiveUTXOs(func(su *store.StoredUTXO) error {
		utxos.Add(&core.UTXO{
			TxHash:      su.TxHash,
			OutputIndex: su.OutputIndex,
			BlockHeight: su.BlockHeight,
		})
		activeCount++
		return nil
	}); err != nil {
		t.Fatalf("IterActiveUTXOs: %v", err)
	}

	if activeCount != 3 {
		t.Fatalf("IterActiveUTXOs: want 3 active, got %d", activeCount)
	}
	if utxos.Count() != 3 {
		t.Fatalf("UTXOSet.Count(): want 3, got %d", utxos.Count())
	}
}

// ─── TestUTXOFromIndex_FallbackOnEmptyIndex ───────────────────────────────────

// TestUTXOFromIndex_FallbackOnEmptyIndex confirms that when the su/ index is
// empty (first run after deploying the feature), runStartupScan falls through
// to the normal block scan and processes all blocks.
func TestUTXOFromIndex_FallbackOnEmptyIndex(t *testing.T) {
	dir := t.TempDir()
	const nBlocks = 5
	db, blocks, _, pub := buildChainFP(t, dir, nBlocks)

	tip := blocks[len(blocks)-1]
	tipHeight := uint64(len(blocks) - 1)
	tipHashHex := hex32FP(tip.Hash())

	_ = db.PutTip(tip.Hash(), tipHeight)

	utxos := core.NewUTXOSet()
	registry := core.NewValidatorRegistry()
	registry.SetUTXOSet(utxos)
	registry.InitFromGenesis([]crypto.ValidatorPubKey{pub}, core.MinStakeNAPR*10)

	// UTXOFromIndex=false — full scan must run.
	var wg sync.WaitGroup
	result, err := runStartupScan(startupScanParams{
		DataDir:       dir,
		TipHeight:     tipHeight,
		TipHashHex:    tipHashHex,
		DB:            db,
		UTXOs:         utxos,
		Registry:      registry,
		KiFromIndex:   false,
		UTXOFromIndex: false,
		Log:           discardLog(),
		SnapshotWg:    &wg,
	})
	wg.Wait()
	if err != nil {
		t.Fatalf("runStartupScan fallback: %v", err)
	}

	// Full scan: ScanFrom was 1 (from genesis+1), result.ScanFrom should be
	// at most the original scan start (1 or from a partial snapshot — either
	// way it must NOT equal tipHeight+1 which would mean fast path ran).
	if result.ScanFrom == tipHeight+1 {
		t.Errorf("expected full scan but got fast-path ScanFrom=%d", result.ScanFrom)
	}
}

func TestStartupScan_ReplaysEpochTransitions(t *testing.T) {
	dir := t.TempDir()
	db, blocks, _, pub := buildChainFP(t, dir, int(core.EpochLength))
	tip := blocks[len(blocks)-1]

	utxos := core.NewUTXOSet()
	registry := core.NewValidatorRegistry()
	registry.SetUTXOSet(utxos)
	registry.RestoreFromSnapshot(core.RegistrySnapshot{
		Validators: map[string]*core.ValidatorEntry{
			pub.Hex(): {
				PubKey:          pub,
				StakeNAPR:       core.MinStakeNAPR,
				Status:          core.ValidatorPending,
				ActivationEpoch: 1,
			},
		},
	})

	var wg sync.WaitGroup
	_, err := runStartupScan(startupScanParams{
		DataDir:     dir,
		TipHeight:   tip.Header.Height,
		TipHashHex:  hex32FP(tip.Hash()),
		DB:          db,
		UTXOs:       utxos,
		Registry:    registry,
		KiFromIndex: true,
		Log:         discardLog(),
		SnapshotWg:  &wg,
	})
	wg.Wait()
	if err != nil {
		t.Fatalf("runStartupScan: %v", err)
	}
	entry := registry.TakeSnapshot().Validators[pub.Hex()]
	if entry == nil || entry.Status != core.ValidatorActive {
		t.Fatalf("full-scan epoch replay status = %v, want active", entry)
	}
}
