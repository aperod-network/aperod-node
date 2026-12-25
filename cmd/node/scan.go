package main

// scan.go — startup block-scan logic extracted from run() so that both main.go
// and integration tests can call the same production code path.

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"runtime"
	"runtime/debug"
	"sync"
	"time"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/store"
)

// startupScanResult is returned by runStartupScan and exposes the values
// that integration tests need to assert on.
type startupScanResult struct {
	// ScanFrom is the first height that was actually read from the DB during
	// the scan.  It equals partial.TipHeight+1 when a checkpoint was found,
	// or 1 when no checkpoint existed.
	ScanFrom uint64
	// TxTotal is the final non-coinbase transaction counter.
	TxTotal int64
}

type startupScanDB interface {
	GetRawBlockByHeight(height uint64) ([]byte, error)
	PutTxIdx(txHash crypto.Hash32, height uint64, txIdx int) error
	PutUTXO(txHash crypto.Hash32, outIdx uint32, u *store.StoredUTXO) error
	MarkKeyImageSpent(ki crypto.KeyImage) error
	PutStakeBlockHeight(height uint64) error
	LoadActiveUTXOCount(tipHashHex string) (int, bool, error)
	LoadTxIdxCompleteHeight() (uint64, bool, error)
	StoreActiveUTXOCount(tipHashHex string, n int) error
	StoreTxIdxCompleteHeight(height uint64) error
	StoreTxTotal(total int64) error
}

type startupIndexCompletionDB interface {
	EnsureRingMemberIndex() error
	GetBlockHashByHeight(height uint64) (crypto.Hash32, error)
	StoreStartupIndexCompletionAtTip(height uint64, hash crypto.Hash32) error
}

type startupStakeBlockIndexDB interface {
	IterStakeBlockHeights(func(uint64) error) error
}

type startupCanonicalBlockHashDB interface {
	GetBlockHashByHeight(height uint64) (crypto.Hash32, error)
}

func loadStakeBlockHeights(db startupStakeBlockIndexDB, tipHeight uint64) ([]uint64, error) {
	var heights []uint64
	if err := db.IterStakeBlockHeights(func(height uint64) error {
		if height > tipHeight {
			return fmt.Errorf("stake-block index contains future height %d above tip %d", height, tipHeight)
		}
		if len(heights) > 0 && height <= heights[len(heights)-1] {
			return fmt.Errorf("stake-block index is not strictly increasing at height %d", height)
		}
		heights = append(heights, height)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read stake-block index: %w", err)
	}
	return heights, nil
}

// replayStakeRegistryFromIndex reconstructs validator state from the complete
// stake-block index plus every epoch boundary. The caller must establish that
// the index was completed at the exact canonical tip before using this path.
func replayStakeRegistryFromIndex(
	db startupScanDB,
	registry *core.ValidatorRegistry,
	stakeBlockHeights []uint64,
	tipHeight uint64,
	log *slog.Logger,
) error {
	canonicalDB, ok := db.(startupCanonicalBlockHashDB)
	if !ok {
		return fmt.Errorf("stake-index replay requires canonical height-hash reads")
	}
	for i, height := range stakeBlockHeights {
		if height > tipHeight || (i > 0 && height <= stakeBlockHeights[i-1]) {
			return fmt.Errorf("stake-block index is not strictly increasing within tip at height %d", height)
		}
	}

	replayStakeBlock := func(height uint64) error {
		raw, fetchErr := db.GetRawBlockByHeight(height)
		if fetchErr != nil {
			return fmt.Errorf("indexed stake block %d is unavailable: %w", height, fetchErr)
		}
		if raw == nil {
			return fmt.Errorf("indexed stake block %d is missing", height)
		}
		var block core.Block
		if err := json.Unmarshal(raw, &block); err != nil {
			return fmt.Errorf("decode indexed stake block %d: %w", height, err)
		}
		if block.Header.Height != height {
			return fmt.Errorf("indexed stake block %d contains height %d", height, block.Header.Height)
		}
		indexedHash, err := canonicalDB.GetBlockHashByHeight(height)
		if err != nil {
			return fmt.Errorf("read canonical height index for stake block %d: %w", height, err)
		}
		authority := registry.SignatureAuthority(block.Header.ValidatorPub, height)
		if !block.Header.MatchesCanonicalIndexHash(indexedHash, authority) {
			return fmt.Errorf("indexed stake block %d does not match its canonical height hash", height)
		}
		hasStake := false
		for _, tx := range block.Txs {
			if tx.AffectsValidatorRegistry() {
				hasStake = true
				break
			}
		}
		if !hasStake {
			return fmt.Errorf("stake-block index height %d contains no stake transaction", height)
		}
		if err := registry.ReplayBlockStakeTxs(block.Txs, height); err != nil {
			return fmt.Errorf("stake replay at height %d: %w", height, err)
		}
		return nil
	}

	stakeIndex := 0
	nextEpochHeight := core.EpochLength
	for {
		hasStakeBlock := stakeIndex < len(stakeBlockHeights)
		hasEpoch := nextEpochHeight != 0 && nextEpochHeight <= tipHeight
		if !hasStakeBlock && !hasEpoch {
			break
		}
		if hasStakeBlock && (!hasEpoch || stakeBlockHeights[stakeIndex] <= nextEpochHeight) {
			height := stakeBlockHeights[stakeIndex]
			if err := replayStakeBlock(height); err != nil {
				return fmt.Errorf("stake-index replay: %w", err)
			}
			stakeIndex++
			continue
		}
		registry.UpdateEpoch(nextEpochHeight)
		if tipHeight-nextEpochHeight < core.EpochLength {
			nextEpochHeight = 0
		} else {
			nextEpochHeight += core.EpochLength
		}
	}
	log.Info("stake-index registry replay complete",
		"tip_height", tipHeight,
		"stake_blocks_replayed", len(stakeBlockHeights),
	)
	return nil
}

// rebuildRegistryFromCanonicalStakeIndex rejects registry contents restored
// from old snapshots and reconstructs them from the exact-tip-complete index.
// This is safe only because the caller supplies the genesis baseline and the
// durable index marker must match the live canonical tip.
func rebuildRegistryFromCanonicalStakeIndex(
	db *store.DB,
	registry *core.ValidatorRegistry,
	genesisBaseline core.RegistrySnapshot,
	dynamicMinNAPR uint64,
	utxos *core.UTXOSet,
	tipHeight uint64,
	tipHash crypto.Hash32,
	log *slog.Logger,
) error {
	completion, found, err := db.LoadStartupIndexCompletion()
	if err != nil {
		return fmt.Errorf("load startup index completion before registry replay: %w", err)
	}
	if !found || !completion.Matches(tipHeight, tipHash) {
		return fmt.Errorf("registry replay requires startup indexes complete at the exact canonical tip")
	}
	indexedTip, err := db.GetBlockHashByHeight(tipHeight)
	if err != nil || indexedTip != tipHash {
		return fmt.Errorf("registry replay tip differs from canonical height index: %v", err)
	}
	heights, err := loadStakeBlockHeights(db, tipHeight)
	if err != nil {
		return err
	}
	genesisBaseline.DynamicMinNAPR = dynamicMinNAPR
	registry.RestoreFromSnapshot(genesisBaseline)
	registry.SetUTXOSet(utxos)
	return replayStakeRegistryFromIndex(db, registry, heights, tipHeight, log)
}

// saveRegistryReplaySnapshot durably records a registry only after its replay
// marker still matches the exact canonical tip. It is used to migrate snapshots
// written before registry replay semantics were versioned.
func saveRegistryReplaySnapshot(
	dataDir string,
	db *store.DB,
	utxos *core.UTXOSet,
	registry *core.ValidatorRegistry,
	tipHeight uint64,
	tipHash crypto.Hash32,
	txTotal int64,
) error {
	completion, found, err := db.LoadStartupIndexCompletion()
	if err != nil {
		return fmt.Errorf("verify registry replay marker before snapshot save: %w", err)
	}
	if !found || !completion.Matches(tipHeight, tipHash) {
		return fmt.Errorf("refusing registry replay snapshot without exact-tip completion marker")
	}
	indexedTip, err := db.GetBlockHashByHeight(tipHeight)
	if err != nil || indexedTip != tipHash {
		return fmt.Errorf("refusing registry replay snapshot for noncanonical tip: %v", err)
	}
	tipHashHex := fmt.Sprintf("%x", tipHash[:])
	snap := startupSnapshot{
		Version:               snapVersion,
		TipHeight:             tipHeight,
		TipHashHex:            tipHashHex,
		TxTotal:               txTotal,
		RegistryReplayVersion: startupRegistryReplayVersion,
		IndexCompletion:       startupIndexCompletionProofForTip(db, tipHeight, tipHashHex),
		SavedAt:               time.Now(),
		UTXOs:                 utxos.TakeSnapshotView(),
		Registry:              registry.TakeSnapshot(),
	}
	if snap.IndexCompletion == nil {
		return fmt.Errorf("refusing registry replay snapshot without embedded index proof")
	}
	if err := saveStartupSnapshot(dataDir, snap); err != nil {
		return fmt.Errorf("persist registry replay snapshot: %w", err)
	}
	return nil
}

// startupScanParams bundles every input required by runStartupScan.
// All pointer fields must be non-nil.
type startupScanParams struct {
	DataDir     string
	TipHeight   uint64
	TipHashHex  string // hex-encoded tip block hash (for the post-scan snapshot)
	DB          startupScanDB
	UTXOs       *core.UTXOSet
	Registry    *core.ValidatorRegistry
	KiFromIndex bool  // true when key images were pre-loaded from the DB index
	InitTxTotal int64 // pre-loaded tx total (used when KiFromIndex is true)

	// UTXOFromIndex, when true together with KiFromIndex, means the active
	// UTXO set was already loaded from db.IterActiveUTXOs by the caller.
	// The full block scan is skipped; only stake blocks listed in
	// StakeBlockHeights are fetched for registry replay.
	UTXOFromIndex     bool
	StakeBlockHeights []uint64 // heights of blocks that contain stake txs (ascending)

	// ResumeScanFrom, when non-zero, causes runStartupScan to start the
	// block loop at ResumeScanFrom+1 instead of searching for a partial
	// intermediate checkpoint.  Set this when the caller has already
	// pre-seeded the UTXOSet and key-image set from a rescue snapshot so
	// that only blocks after that snapshot height need processing.
	ResumeScanFrom uint64
	Log            *slog.Logger

	// UTXOCountTolerancePct is the maximum allowed percentage difference
	// between a checkpoint's active UTXO count and the count stored in the DB
	// before the checkpoint is rejected and the scan starts from block 1.
	// Mirrors cfg.Snapshot.UTXOCountTolerancePct.  0 means exact match required.
	UTXOCountTolerancePct float64

	// CheckpointInterval is the number of blocks between intermediate snapshots
	// saved during the scan.  0 means use the default (50 000).
	// Mirrors cfg.Snapshot.ScanCheckpointInterval.
	CheckpointInterval uint64

	// MaxMissingBlocks is the maximum number of individual blocks that may be
	// absent from the LevelDB store before the scan returns a fatal error.
	// The tx-index fast-path already warns and skips missing blocks; a small
	// allowance here lets a node with an isolated store gap (e.g. a single
	// block lost during a hard-kill) start instead of crash-looping.
	// Each skipped block is logged at ERROR level.  0 → default of 10.
	MaxMissingBlocks uint64

	// SetSyncProgress may be nil; when non-nil it is called every 1 000 blocks
	// so that callers can report syncing progress to external consumers.
	SetSyncProgress func(syncing, tip uint64)

	// SnapshotWg, when non-nil, has Add(1)/Done() called around every
	// goroutine that writes a snapshot file.  Tests pass a *sync.WaitGroup
	// and call Wait() before asserting on log output or temp-dir contents;
	// production callers leave it nil.
	SnapshotWg *sync.WaitGroup

	// GCHook, when non-nil, is called in place of runtime.GC() each time the
	// cumulative UTXO output counter crosses a gcUTXOInterval boundary during
	// the main scan loop.  The argument is the current value of utxoCount at
	// the moment the boundary is crossed (always a multiple of gcUTXOInterval).
	// Tests inject a recording function here to assert on the exact boundary
	// sequence without running a real GC cycle.  Production callers leave it nil.
	GCHook func(utxoCount uint64)
	// GCHookInterval overrides the production cadence when GCHook is set.
	// Zero preserves the production interval.
	GCHookInterval uint64

	// ForceFullScan disables all snapshot resume and index fast paths. It is
	// required when rebuilding derived indexes after a missing or mismatched
	// completion marker.
	ForceFullScan bool
	// RequireCompleteIndex additionally requires an exact, gap-free canonical
	// replay from genesis and publishes the tip-bound completion marker only
	// after the final snapshot and ring-member index are durable.
	RequireCompleteIndex      bool
	ExpectedGenesisHeaderHash crypto.Hash32
	ExpectedGenesisIndexHash  crypto.Hash32
	// IndexWriteHealthy reports failures from non-returning UTXO callbacks.
	// A false result prevents the completion marker from being written.
	IndexWriteHealthy func() bool
}

// runStartupScan performs the unified startup block scan:
//  1. Checks for a partial intermediate checkpoint (findLatestSnapshot) and
//     restores UTXOSet + ValidatorRegistry from it when found.
//  2. Scans blocks from scanFrom (checkpoint+1, or 1) through TipHeight,
//     rebuilding the active UTXO set, spent key images, and stake registry.
//  3. Saves an intermediate checkpoint every p.CheckpointInterval blocks (default
//     50 000) so that a future crash mid-scan can resume from the checkpoint.
//  4. Saves a full tip-height snapshot after the scan completes.
//
// On return, p.UTXOs and p.Registry reflect the fully-rebuilt state.
// The caller is responsible for loading the key-image index before calling
// this function (when KiFromIndex is true).
func runStartupScan(p startupScanParams) (startupScanResult, error) {
	const syncProgressInterval = uint64(1000)   // report every 1 000 blocks
	const defaultGCUTXOInterval = uint64(50000) // force GC every 50 000 UTXOs processed
	var completionDB startupIndexCompletionDB
	if p.RequireCompleteIndex {
		if !p.ForceFullScan || p.KiFromIndex || p.UTXOFromIndex || p.ResumeScanFrom != 0 {
			return startupScanResult{}, fmt.Errorf("complete-index rebuild requires a forced full scan without seeded indexes")
		}
		if p.ExpectedGenesisHeaderHash == (crypto.Hash32{}) || p.ExpectedGenesisIndexHash == (crypto.Hash32{}) {
			return startupScanResult{}, fmt.Errorf("complete-index rebuild requires signed genesis header and index hashes")
		}
		tipHash, err := hex.DecodeString(p.TipHashHex)
		if err != nil || len(tipHash) != len(crypto.Hash32{}) {
			return startupScanResult{}, fmt.Errorf("complete-index rebuild tip hash must be 32 bytes of hex")
		}
		completionDB, _ = p.DB.(startupIndexCompletionDB)
		if completionDB == nil {
			return startupScanResult{}, fmt.Errorf("complete-index rebuild database does not support completion markers")
		}
	}
	gcUTXOInterval := defaultGCUTXOInterval
	if p.GCHook != nil && p.GCHookInterval != 0 {
		gcUTXOInterval = p.GCHookInterval
	}

	// ── DB-index fast path ────────────────────────────────────────────────
	// When UTXOFromIndex is true, both the active UTXO set and the spent
	// key-image set have already been loaded from LevelDB by the caller.
	// Skip the full block scan; only replay stake transactions from the
	// pre-indexed block heights so the ValidatorRegistry is up to date.
	if p.UTXOFromIndex {
		p.Log.Info("db-index fast path: replaying stake blocks only",
			"stake_block_count", len(p.StakeBlockHeights),
			"tip_height", p.TipHeight,
		)
		if err := replayStakeRegistryFromIndex(p.DB, p.Registry, p.StakeBlockHeights, p.TipHeight, p.Log); err != nil {
			return startupScanResult{}, err
		}
		p.Log.Info("db-index fast path complete",
			"tip_height", p.TipHeight,
			"stake_blocks_replayed", len(p.StakeBlockHeights),
			"unspent_outputs", p.UTXOs.Count(),
		)
		// Save a tip snapshot so the next restart uses the snapshot path.
		snapToSave := startupSnapshot{
			Version:               snapVersion,
			TipHeight:             p.TipHeight,
			TipHashHex:            p.TipHashHex,
			TxTotal:               p.InitTxTotal,
			RegistryReplayVersion: startupRegistryReplayVersion,
			SavedAt:               time.Now(),
			UTXOs:                 p.UTXOs.TakeSnapshotView(),
			Registry:              p.Registry.TakeSnapshot(),
		}
		if db, ok := p.DB.(*store.DB); ok {
			snapToSave.IndexCompletion = startupIndexCompletionProofForTip(db, p.TipHeight, p.TipHashHex)
		}
		if p.SnapshotWg != nil {
			p.SnapshotWg.Add(1)
		}
		go func() {
			if p.SnapshotWg != nil {
				defer p.SnapshotWg.Done()
			}
			if saveErr := saveStartupSnapshot(p.DataDir, snapToSave); saveErr != nil {
				p.Log.Warn("db-index fast path: failed to save snapshot", "err", saveErr)
			} else {
				p.Log.Info("startup snapshot saved after db-index fast path", "tip_height", p.TipHeight)
				deleteOldSnapshots(p.DataDir, p.TipHeight)
			}
		}()
		return startupScanResult{ScanFrom: p.TipHeight + 1, TxTotal: p.InitTxTotal}, nil
	}

	checkpointInterval := p.CheckpointInterval
	if checkpointInterval == 0 {
		checkpointInterval = 50000 // default: save intermediate snapshot every 50 000 blocks
	}
	maxMissing := p.MaxMissingBlocks
	if maxMissing == 0 {
		maxMissing = 5000 // tolerate up to 5 000 missing blocks before giving up
	}
	var missingBlockCount uint64

	// ── Partial snapshot resume ───────────────────────────────────────────
	// If an exact-tip snapshot was not found by the caller, look for the most
	// recent intermediate checkpoint saved during a previous scan.  Restoring
	// from it means we only need to replay blocks since that checkpoint.
	scanFrom := uint64(1)
	txTotal := p.InitTxTotal
	if p.ForceFullScan {
		scanFrom = 0
		p.Log.Info("complete-index rebuild: ignoring snapshots and scanning from genesis",
			"tip_height", p.TipHeight)
	} else if p.ResumeScanFrom > 0 {
		// Caller pre-seeded UTXOSet + key-image set from a rescue snapshot.
		// Start the block loop immediately after that snapshot's tip height.
		// Skip findLatestSnapshot: the rescue snapshot IS the checkpoint.
		scanFrom = p.ResumeScanFrom + 1
		p.Log.Info("scan resuming after rescue snapshot",
			"resume_from", scanFrom,
			"tip_height", p.TipHeight,
			"blocks_to_scan", p.TipHeight-p.ResumeScanFrom,
		)
	} else if partial := findLatestSnapshot(p.DataDir, p.TipHeight, p.Log); partial != nil {
		// Cross-check: verify the snapshot's recorded TipHashHex against the
		// actual block stored in the DB at that height.  A mismatch means the
		// block was reorganized (e.g. in dev/test) after the checkpoint was
		// written; restoring stale UTXO state would cause silent corruption.
		// In that case we discard the checkpoint and scan from block 1.
		hashOK := false
		dbRaw, dbErr := p.DB.GetRawBlockByHeight(partial.TipHeight)
		if dbErr != nil || dbRaw == nil {
			p.Log.Warn("partial snapshot discarded — cannot fetch block for hash check",
				"snapshot_height", partial.TipHeight, "err", dbErr)
		} else {
			var dbBlk core.Block
			if jsonErr := json.Unmarshal(dbRaw, &dbBlk); jsonErr != nil {
				p.Log.Warn("partial snapshot discarded — cannot decode block for hash check",
					"snapshot_height", partial.TipHeight, "err", jsonErr)
			} else {
				dbHash := dbBlk.Hash()
				dbHashHex := fmt.Sprintf("%x", dbHash[:])
				if dbHashHex == partial.TipHashHex {
					hashOK = true
				} else {
					p.Log.Warn("partial snapshot discarded — hash mismatch against DB block",
						"snapshot_height", partial.TipHeight,
						"snapshot_hash", partial.TipHashHex,
						"db_hash", dbHashHex,
					)
				}
			}
		}
		if hashOK {
			// ── UTXO count divergence check (partial checkpoint) ─────────────
			// Compare the checkpoint's active UTXO count against the hash-keyed
			// metadata written when this checkpoint was saved.  A mismatch beyond
			// tolerance indicates a stale or partially-written checkpoint and
			// causes the resume path to fall back to a full scan from block 1.
			// The check is skipped when no metadata exists for this hash (e.g.
			// the checkpoint pre-dates this feature or the process crashed before
			// the metadata write) — the safe direction is to accept.
			utxoCountOK := true
			partialSnapCount := len(partial.UTXOs.ActiveUTXOs)
			if dbActiveCount, dbHasCount, countErr := p.DB.LoadActiveUTXOCount(partial.TipHashHex); countErr != nil {
				p.Log.Warn("partial snapshot UTXO count check skipped — db metadata error",
					"snapshot_height", partial.TipHeight, "err", countErr)
			} else if dbHasCount {
				diff := partialSnapCount - dbActiveCount
				if diff < 0 {
					diff = -diff
				}
				larger := dbActiveCount
				if partialSnapCount > larger {
					larger = partialSnapCount
				}
				var diffPct float64
				if larger > 0 {
					diffPct = float64(diff) / float64(larger) * 100.0
				}
				if diffPct > p.UTXOCountTolerancePct {
					p.Log.Warn("partial snapshot discarded — active UTXO count diverges from saved count; scanning from block 1",
						"snapshot_height", partial.TipHeight,
						"snapshot_active_utxos", partialSnapCount,
						"db_last_active_utxos", dbActiveCount,
						"diff_pct", fmt.Sprintf("%.2f%%", diffPct),
						"tolerance_pct", p.UTXOCountTolerancePct,
					)
					utxoCountOK = false
				} else {
					p.Log.Info("partial snapshot UTXO count check passed",
						"snapshot_height", partial.TipHeight,
						"snapshot_active_utxos", partialSnapCount,
						"db_last_active_utxos", dbActiveCount,
						"diff_pct", fmt.Sprintf("%.2f%%", diffPct),
					)
				}
			}
			if utxoCountOK {
				p.UTXOs.RestoreFromSnapshot(partial.UTXOs)
				p.Registry.RestoreFromSnapshot(partial.Registry)
				p.Registry.SetUTXOSet(p.UTXOs)
				if partial.TxTotal > 0 {
					txTotal = partial.TxTotal
				}
				scanFrom = partial.TipHeight + 1
				p.Log.Info("partial snapshot loaded — resuming scan from checkpoint",
					"snapshot_height", partial.TipHeight,
					"resume_from", scanFrom,
					"tip_height", p.TipHeight,
					"blocks_to_scan", p.TipHeight-partial.TipHeight,
				)
				runtime.GC()
				debug.FreeOSMemory()
			}
		}
	}

	// ── txidx_complete_height continuity check ────────────────────────────
	// Read the existing marker before the scan begins so we can decide
	// after the scan whether the combined coverage (previousScan + thisScan)
	// is contiguous from block 1.  If it is not (e.g. this is a suffix-only
	// checkpoint-resume run and the pre-checkpoint prefix was not previously
	// indexed), we must NOT advance the marker to TipHeight — doing so would
	// make the background backfill goroutine skip the unindexed prefix.
	existingTxIdxComplete, txIdxMarkerFound, txIdxMarkerErr := p.DB.LoadTxIdxCompleteHeight()
	if p.RequireCompleteIndex {
		if txIdxMarkerErr != nil {
			return startupScanResult{}, fmt.Errorf(
				"complete-index rebuild: read transaction-index completion marker: %w", txIdxMarkerErr)
		}
		if txIdxMarkerFound {
			return startupScanResult{}, fmt.Errorf(
				"complete-index rebuild requires transaction-index completion to be invalidated first")
		}
	}
	if txIdxMarkerErr != nil {
		existingTxIdxComplete = 0
		txIdxMarkerFound = false
	}

	// txIdxHighWater is the highest block height for which we have confirmed
	// that all blocks from the coverage base through that height have their
	// t/ entries successfully written.  It only advances when the coverage is
	// contiguous: every block from the previous marker through the current
	// height must have been processed without a fetch error or PutTxIdx failure.
	//
	// txIdxContiguous starts true when this scan can form a contiguous prefix
	// from block 1 (either scanFrom==1, or the existing marker covers up to
	// scanFrom-1).  It becomes permanently false the moment a missing block or
	// a PutTxIdx write error is encountered; txIdxHighWater stops advancing.
	txIdxHighWater := existingTxIdxComplete
	txIdxContiguous := (scanFrom <= 1 || existingTxIdxComplete+1 >= scanFrom)

	// ── Main scan loop ─────────────────────────────────────────────────────
	var msScanStart runtime.MemStats
	runtime.ReadMemStats(&msScanStart)
	scanStart := time.Now()
	p.Log.Info("running startup block scan",
		"tip_height", p.TipHeight,
		"scan_from", scanFrom,
		"ki_from_index", p.KiFromIndex,
		"heap_sys_mib_before", msScanStart.Sys/(1024*1024),
	)

	var txCount int64
	blocksWithStake := 0
	kiCount := 0           // only used when !KiFromIndex
	utxoCount := uint64(0) // cumulative output count; drives periodic GC

	// observedProducers collects every distinct ValidatorPub seen in block headers
	// during this scan.  Used below to seed the registry when the partial snapshot
	// pre-dates registry snapshotting and no stake txs appear in the scanned range.
	observedProducers := make(map[string]crypto.ValidatorPubKey)
	var expectedTipHash, previousCanonicalIndexHash crypto.Hash32
	var previousCanonicalParentHashes [4]crypto.Hash32
	if p.RequireCompleteIndex {
		decodedTipHash, _ := hex.DecodeString(p.TipHashHex)
		copy(expectedTipHash[:], decodedTipHash)
	}

	for h := scanFrom; h <= p.TipHeight; h++ {
		if p.SetSyncProgress != nil && h%syncProgressInterval == 0 {
			p.SetSyncProgress(h, p.TipHeight)
		}

		raw, fetchErr := p.DB.GetRawBlockByHeight(h)
		if fetchErr != nil || raw == nil {
			if p.RequireCompleteIndex {
				return startupScanResult{}, fmt.Errorf(
					"complete-index rebuild: canonical block %d is missing or unreadable: %v",
					h, fetchErr)
			}
			missingBlockCount++
			p.Log.Error("startup scan: block missing from store — skipping height",
				"height", h,
				"err", fetchErr,
				"missing_so_far", missingBlockCount,
				"max_allowed", maxMissing,
			)
			// A missing block breaks the contiguous t/ coverage chain.
			// Stop advancing the high-water mark so the marker is never
			// written past the last fully-indexed height.
			txIdxContiguous = false
			if missingBlockCount > maxMissing {
				return startupScanResult{}, fmt.Errorf(
					"startup scan: too many missing blocks (%d > %d allowed); "+
						"last missing height %d — node cannot start safely; "+
						"repair the store and restart",
					missingBlockCount, maxMissing, h)
			}
			continue
		}
		var b core.Block
		if parseErr := json.Unmarshal(raw, &b); parseErr != nil {
			return startupScanResult{}, fmt.Errorf(
				"startup scan: cannot decode block at height %d: %w — "+
					"node cannot start safely; repair the store and restart",
				h, parseErr)
		}
		if p.RequireCompleteIndex {
			if b.Header.Height != h {
				return startupScanResult{}, fmt.Errorf(
					"complete-index rebuild: height index %d contains block height %d", h, b.Header.Height)
			}
			indexedHash, hashErr := completionDB.GetBlockHashByHeight(h)
			if hashErr != nil {
				return startupScanResult{}, fmt.Errorf(
					"complete-index rebuild: read canonical height index at %d: %w", h, hashErr)
			}
			authority := p.Registry.SignatureAuthority(b.Header.ValidatorPub, h)
			if !b.Header.MatchesCanonicalIndexHash(indexedHash, authority) {
				return startupScanResult{}, fmt.Errorf(
					"complete-index rebuild: block body is not authenticated by canonical index at height %d", h)
			}
			if h == 0 {
				if b.Header.PrevHash != (crypto.Hash32{}) ||
					b.Hash() != p.ExpectedGenesisHeaderHash ||
					indexedHash != p.ExpectedGenesisIndexHash {
					return startupScanResult{}, fmt.Errorf(
						"complete-index rebuild: stored genesis does not match configured chain identity")
				}
			} else {
				parentMatches := false
				for _, parentHash := range previousCanonicalParentHashes {
					if b.Header.PrevHash == parentHash {
						parentMatches = true
						break
					}
				}
				if !parentMatches {
					return startupScanResult{}, fmt.Errorf(
						"complete-index rebuild: canonical parent mismatch at height %d", h)
				}
			}
			if h == p.TipHeight && indexedHash != expectedTipHash {
				return startupScanResult{}, fmt.Errorf(
					"complete-index rebuild: final canonical index hash at height %d does not match stored tip", h)
			}
			previousCanonicalIndexHash = indexedHash
			previousCanonicalParentHashes = core.CanonicalParentHashCandidates(b.Header)
		}

		// Track block producer pubkeys so we can seed the registry later if
		// the scanned range contained no stake transactions (e.g. a relay node
		// bootstrapped from a partial snapshot that pre-dates registry snapshotting).
		if len(b.Header.ValidatorPub) > 0 {
			key := fmt.Sprintf("%x", []byte(b.Header.ValidatorPub))
			if _, seen := observedProducers[key]; !seen {
				pub := make(crypto.ValidatorPubKey, len(b.Header.ValidatorPub))
				copy(pub, b.Header.ValidatorPub)
				observedProducers[key] = pub
			}
		}

		// Goal 2: rebuild the active UTXO set.
		//
		// When the key-image index pre-loaded every spent key image
		// (KiFromIndex=true), ApplyBlock's pass-1 double-spend check would
		// reject every spending block: outputs would be lost, spent ring
		// members would stay wrongly active, and the spentPubKeys ring-decoy
		// pool (Phase 2 privacy) would never be rebuilt.  Replay the block
		// via the pass-2-only path instead — the blocks are canonical and
		// were fully validated when first accepted.
		if p.RequireCompleteIndex || p.KiFromIndex {
			p.UTXOs.ReplayBlockKnownSpends(&b)
		} else if applyErr := p.UTXOs.ApplyBlock(&b); applyErr != nil {
			return startupScanResult{}, fmt.Errorf(
				"startup scan: ApplyBlock failed at height %d: %w — "+
					"node cannot start safely; repair the store and restart",
				h, applyErr)
		}

		// UTXO index backfill + tx-hash index backfill.
		// PutTxIdx is written alongside PutUTXO.  Errors from PutTxIdx
		// are tracked: a write failure stops the high-water mark from
		// advancing so the marker never claims coverage past an unwritten
		// t/ entry.  UTXO persistence is required for later reconciliation and
		// restart recovery, so a failed write aborts startup before a snapshot
		// can certify the partially-indexed state.
		txIdxBlockOK := txIdxContiguous // false already when prefix has a gap
		for txPos, tx := range b.Txs {
			txHash := tx.Hash()
			if putErr := p.DB.PutTxIdx(txHash, h, txPos); putErr != nil {
				if p.RequireCompleteIndex {
					return startupScanResult{}, fmt.Errorf(
						"complete-index rebuild: persist transaction index at block %d tx[%d]: %w",
						h, txPos, putErr)
				}
				// Log once per block (txIdxContiguous guards repeated logs).
				if txIdxContiguous {
					p.Log.Warn("startup scan: PutTxIdx failed — t/ coverage stops here",
						"height", h, "err", putErr)
					txIdxContiguous = false
				}
				txIdxBlockOK = false
			}
			for i, out := range tx.Outputs {
				su := &store.StoredUTXO{
					TxHash:         txHash,
					OutputIndex:    uint32(i),
					OneTimePub:     out.OneTimePub,
					TxPubKey:       out.TxPubKey,
					AmountCommit:   out.AmountCommit,
					EncAmount:      out.EncAmount,
					BlockHeight:    b.Header.Height,
					ProtocolLocked: tx.IsGuardianFund(),
				}
				if putErr := p.DB.PutUTXO(txHash, uint32(i), su); putErr != nil {
					return startupScanResult{}, fmt.Errorf(
						"startup scan: persist UTXO at block %d tx[%d] output[%d]: %w",
						h, txPos, i, putErr)
				}
				utxoCount++
				if utxoCount%gcUTXOInterval == 0 {
					if p.GCHook != nil {
						p.GCHook(utxoCount)
					} else {
						runtime.GC()
					}
				}
			}
		}
		// Advance the high-water mark only when every t/ entry for this
		// block was successfully written and coverage is contiguous.
		if txIdxBlockOK {
			txIdxHighWater = h
		}

		// Goal 1 (fallback): mark spent key images and backfill the DB index.
		if !p.KiFromIndex {
			for txIdx, tx := range b.Txs {
				for _, inp := range tx.Inputs {
					p.UTXOs.MarkSpent(inp.KeyImage)
					kiCount++
					if err := p.DB.MarkKeyImageSpent(inp.KeyImage); err != nil {
						return startupScanResult{}, fmt.Errorf(
							"startup scan: persist key image at block %d tx[%d]: %w",
							h, txIdx, err)
					}
				}
				if tx.IsStake() && len(tx.Extra) == core.StakePayloadSizeV4 {
					_, _, _, _, _, _, _, keyImage, _, decodeErr := core.DecodeStakeExtraV4(tx.Extra)
					if decodeErr != nil {
						return startupScanResult{}, fmt.Errorf("scan block %d stake key-image payload: %w", h, decodeErr)
					}
					p.UTXOs.MarkSpent(keyImage)
					kiCount++
					if err := p.DB.MarkKeyImageSpent(keyImage); err != nil {
						return startupScanResult{}, fmt.Errorf("persist stake key image at block %d: %w", h, err)
					}
				}
				images, imagesErr := core.CollateralMigrationKeyImages(tx)
				if imagesErr != nil {
					return startupScanResult{}, fmt.Errorf("scan block %d collateral key images: %w", h, imagesErr)
				}
				for _, image := range images {
					p.UTXOs.MarkSpent(image)
					kiCount++
					if err := p.DB.MarkKeyImageSpent(image); err != nil {
						return startupScanResult{}, fmt.Errorf("persist collateral key image at block %d: %w", h, err)
					}
				}
				if txIdx != 0 || !tx.IsCoinbase() {
					txCount++
				}
			}
		}

		// Goals 3+4: replay stake transactions.
		hasStake := false
		for _, tx := range b.Txs {
			if tx.AffectsValidatorRegistry() {
				hasStake = true
				break
			}
		}
		if hasStake {
			if replayErr := p.Registry.ReplayBlockStakeTxs(b.Txs, b.Header.Height); replayErr != nil {
				return startupScanResult{}, fmt.Errorf(
					"stake replay failed at height %d: %w — "+
						"node cannot start safely; repair the store and restart",
					h, replayErr)
			}
			// Backfill the sb/ index so future fast-path restarts know
			// which blocks to replay for stake reconstruction.
			if err := p.DB.PutStakeBlockHeight(h); err != nil {
				return startupScanResult{}, fmt.Errorf(
					"startup scan: persist stake-block index at height %d: %w",
					h, err)
			}
			blocksWithStake++
		}
		// Match the live consensus transition order: canonical block stake
		// operations are replayed first, then the epoch state is advanced.
		if b.Header.Height > 0 && b.Header.Height%core.EpochLength == 0 {
			p.Registry.UpdateEpoch(b.Header.Height)
		}

		// Intermediate checkpoint every 50 K blocks (goroutine to avoid stalling).
		if !p.RequireCompleteIndex && h%checkpointInterval == 0 && h < p.TipHeight {
			cpTxTotal := txTotal
			if !p.KiFromIndex {
				cpTxTotal = txCount
			}
			cpHashArr := b.Header.Hash()
			cpSnap := startupSnapshot{
				Version:    snapVersion,
				TipHeight:  h,
				TipHashHex: fmt.Sprintf("%x", cpHashArr[:]),
				TxTotal:    cpTxTotal,
				SavedAt:    time.Now(),
				UTXOs:      p.UTXOs.TakeSnapshotView(),
				Registry:   p.Registry.TakeSnapshot(),
			}
			cpActiveCount := len(cpSnap.UTXOs.ActiveUTXOs)
			if p.SnapshotWg != nil {
				p.SnapshotWg.Add(1)
			}
			go func(s startupSnapshot, activeCount int) {
				if p.SnapshotWg != nil {
					defer p.SnapshotWg.Done()
				}
				if cpErr := saveStartupSnapshot(p.DataDir, s); cpErr != nil {
					p.Log.Warn("scan checkpoint save failed", "height", s.TipHeight, "err", cpErr)
				} else {
					p.Log.Info("scan checkpoint saved", "height", s.TipHeight)
					deleteOldSnapshots(p.DataDir, s.TipHeight)
					// Persist the active UTXO count keyed by this checkpoint's
					// tip hash so the resume-path divergence check can validate it.
					if metaErr := p.DB.StoreActiveUTXOCount(s.TipHashHex, activeCount); metaErr != nil {
						p.Log.Warn("scan checkpoint: failed to persist active_utxo_count metadata",
							"height", s.TipHeight, "err", metaErr)
					}
				}
			}(cpSnap, cpActiveCount)
		}
	}

	// Save the verified contiguous t/ coverage extent.
	// txIdxHighWater is the last height for which all blocks in the range
	// [existingTxIdxComplete+1 .. txIdxHighWater] have confirmed t/ entries.
	// Only write the marker when we actually made forward progress so we do
	// not corrupt a valid existing marker on a no-op scan.
	if txIdxHighWater > existingTxIdxComplete || (p.RequireCompleteIndex && !txIdxMarkerFound) {
		if markErr := p.DB.StoreTxIdxCompleteHeight(txIdxHighWater); markErr != nil {
			if p.RequireCompleteIndex {
				return startupScanResult{}, fmt.Errorf(
					"complete-index rebuild: save transaction-index completion marker: %w", markErr)
			}
			p.Log.Warn("failed to persist txidx_complete_height after scan",
				"err", markErr)
		} else {
			p.Log.Info("txidx_complete_height updated",
				"high_water", txIdxHighWater,
				"tip_height", p.TipHeight,
				"contiguous", txIdxContiguous,
			)
		}
	} else if txIdxHighWater < existingTxIdxComplete {
		p.Log.Warn("txidx_complete_height NOT updated: high-water below existing marker",
			"high_water", txIdxHighWater,
			"existing", existingTxIdxComplete,
		)
	}

	// Release UTXO-scan heap to the OS immediately so steady-state operation
	// starts with the minimum possible RSS.  The periodic runtime.GC() calls
	// during the loop already freed heap; FreeOSMemory() returns those pages
	// so GOMEMLIMIT has full headroom before the consensus engine starts.
	debug.FreeOSMemory()

	if !p.KiFromIndex {
		if err := p.DB.StoreTxTotal(txCount); err != nil {
			if p.RequireCompleteIndex {
				return startupScanResult{}, fmt.Errorf(
					"complete-index rebuild: persist transaction total: %w", err)
			}
			p.Log.Warn("failed to persist tx total after block scan", "err", err)
		}
		txTotal = txCount
		p.Log.Info("spent key-image set rebuilt (full block scan)",
			"key_images_marked", kiCount,
			"blocks_scanned", p.TipHeight,
			"total_txs_counted", txCount,
			"utxos_processed", utxoCount,
		)
	}
	if p.RequireCompleteIndex {
		if previousCanonicalIndexHash != expectedTipHash {
			return startupScanResult{}, fmt.Errorf(
				"complete-index rebuild did not reach the stored canonical tip")
		}
		if !txIdxContiguous || txIdxHighWater != p.TipHeight {
			return startupScanResult{}, fmt.Errorf(
				"complete-index rebuild did not complete transaction-index coverage through tip")
		}
		if p.IndexWriteHealthy != nil && !p.IndexWriteHealthy() {
			return startupScanResult{}, fmt.Errorf(
				"complete-index rebuild stopped because a spent-UTXO index callback failed")
		}
		if err := completionDB.EnsureRingMemberIndex(); err != nil {
			return startupScanResult{}, fmt.Errorf("complete-index rebuild: finish ring-member index: %w", err)
		}
	}

	// Scan instrumentation.
	{
		scanElapsed := time.Since(scanStart)
		var msScanEnd runtime.MemStats
		runtime.ReadMemStats(&msScanEnd)
		p.Log.Info("startup scan metrics",
			"elapsed_sec", fmt.Sprintf("%.2f", scanElapsed.Seconds()),
			"key_images_loaded", kiCount,
			"heap_sys_mib_before", msScanStart.Sys/(1024*1024),
			"heap_sys_mib_after", msScanEnd.Sys/(1024*1024),
			"heap_alloc_mib", msScanEnd.HeapAlloc/(1024*1024),
			"heap_sys_delta_mib", (msScanEnd.Sys-msScanStart.Sys)/(1024*1024),
		)
	}
	{
		active, total := p.Registry.Count()
		p.Log.Info("startup scan complete",
			"tip_height", p.TipHeight,
			"blocks_with_stake_txs", blocksWithStake,
			"active_validators", active,
			"total_registered", total,
			"unspent_outputs", p.UTXOs.Count(),
		)

		// ── Observed-producer fallback ────────────────────────────────────────
		// If the scan found no active validators (the partial snapshot pre-dates
		// registry snapshotting and the scanned range had no stake transactions),
		// but we did observe block producers in the headers, seed those pubkeys as
		// Active so the consensus engine does not fall back to the genesis zero-key
		// and reject every incoming block as "block from unknown validator".
		//
		// We use MinStakeNAPR×10 as the seed stake — large enough that these
		// entries survive any epoch churn until a real stake transaction is seen,
		// but they will be overwritten/extended by genuine stake data on the next
		// full scan or once a stake tx arrives.
		if active == 0 && len(observedProducers) > 0 {
			seedPubs := make([]crypto.ValidatorPubKey, 0, len(observedProducers))
			for _, pub := range observedProducers {
				seedPubs = append(seedPubs, pub)
			}
			// SeedFromObservedProducers tags entries as Seeded=true and uses
			// exactly MinStakeNAPR (not ×10) so epoch-churn ordering is not
			// skewed.  The first real stake deposit will demote these sentinels.
			p.Registry.SeedFromObservedProducers(seedPubs)
			seedActive, _ := p.Registry.Count()
			p.Log.Warn("startup scan: registry was empty after scan — seeded observed block producers as active validators (sentinel)",
				"seeded_count", len(seedPubs),
				"seed_stake_napro", core.MinStakeNAPR,
				"active_after_seed", seedActive,
				"tip_height", p.TipHeight,
				"note", "seeded entries are tagged Seeded=true and will be demoted when real stake data arrives",
			)
		}
	}

	// Save a full tip-height snapshot for the next fast-start.
	{
		snapToSave := startupSnapshot{
			Version:    snapVersion,
			TipHeight:  p.TipHeight,
			TipHashHex: p.TipHashHex,
			TxTotal:    txTotal,
			SavedAt:    time.Now(),
			UTXOs:      p.UTXOs.TakeSnapshotView(),
			Registry:   p.Registry.TakeSnapshot(),
		}
		if p.RequireCompleteIndex {
			snapToSave.RegistryReplayVersion = startupRegistryReplayVersion
			snapToSave.IndexCompletion = &startupIndexCompletionProof{
				Version:   store.StartupIndexCompletionVersion,
				TipHeight: p.TipHeight,
				TipHash:   p.TipHashHex,
			}
			activeCount := len(snapToSave.UTXOs.ActiveUTXOs)
			if err := saveStartupSnapshot(p.DataDir, snapToSave); err != nil {
				return startupScanResult{}, fmt.Errorf("complete-index rebuild: save final snapshot: %w", err)
			}
			if err := p.DB.StoreActiveUTXOCount(snapToSave.TipHashHex, activeCount); err != nil {
				return startupScanResult{}, fmt.Errorf(
					"complete-index rebuild: save final active UTXO count: %w", err)
			}
			tipHashBytes, _ := hex.DecodeString(p.TipHashHex)
			var tipHash crypto.Hash32
			copy(tipHash[:], tipHashBytes)
			if err := completionDB.StoreStartupIndexCompletionAtTip(p.TipHeight, tipHash); err != nil {
				return startupScanResult{}, fmt.Errorf(
					"complete-index rebuild: publish completion marker: %w", err)
			}
			// Keep legacy and previous snapshots as recovery evidence. Pruning
			// migration inputs is a separate retention action after the rebuilt
			// state has been independently verified.
			p.Log.Info("complete-index rebuild certified at canonical tip",
				"tip_height", p.TipHeight, "tip_hash", p.TipHashHex)
			return startupScanResult{ScanFrom: scanFrom, TxTotal: txTotal}, nil
		}
		if p.SnapshotWg != nil {
			p.SnapshotWg.Add(1)
		}
		activeCount := len(snapToSave.UTXOs.ActiveUTXOs)
		go func() {
			if p.SnapshotWg != nil {
				defer p.SnapshotWg.Done()
			}
			if saveErr := saveStartupSnapshot(p.DataDir, snapToSave); saveErr != nil {
				p.Log.Warn("failed to save startup snapshot", "err", saveErr)
			} else {
				p.Log.Info("startup snapshot saved", "tip_height", p.TipHeight)
				deleteOldSnapshots(p.DataDir, p.TipHeight)
				// Persist the active UTXO count keyed by tip hash alongside the
				// snapshot so the startup divergence check has an active-only
				// reference count that cannot be overwritten by a concurrent
				// goroutine saving a snapshot at a different height.
				if metaErr := p.DB.StoreActiveUTXOCount(snapToSave.TipHashHex, activeCount); metaErr != nil {
					p.Log.Warn("failed to persist active_utxo_count metadata", "err", metaErr)
				}
			}
		}()
	}

	return startupScanResult{ScanFrom: scanFrom, TxTotal: txTotal}, nil
}
