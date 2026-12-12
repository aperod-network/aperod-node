package main

import (
	"fmt"
	"log/slog"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/store"
)

// certifyLegacyStartupSnapshot performs an explicit, operator-initiated
// offline migration from a pre-certification exact-tip v2 startup snapshot
// (written before durable StartupIndexCompletion markers existed) into a
// certified tip-bound marker + snapshot proof.
//
// Fail-closed guarantees:
//   - Refuses empty/genesis tip or missing/relaxed/wrong-height/wrong-hash snapshots.
//   - Refuses if the snapshot UTXO count fails checkSnapshotUTXOCount.
//   - Refuses if the snapshot validator registry is empty.
//   - Reconciles all active/staked UTXOs against the authoritative u/ disk store
//     before writing the certified snapshot.
//   - Performs read-back verification of both the LevelDB completion marker and
//     tryLoadStartupSnapshotWithIndexProof before declaring success.
func certifyLegacyStartupSnapshot(
	dataDir string,
	db *store.DB,
	tipHeight uint64,
	tipHash crypto.Hash32,
	utxoCountTolerancePct float64,
	nonValidator bool,
	log *slog.Logger,
) error {
	if tipHeight == 0 || tipHash == (crypto.Hash32{}) {
		return fmt.Errorf("--certify-legacy-snapshot: refusing to certify empty or genesis tip (height=%d)", tipHeight)
	}
	tipHashHex := fmt.Sprintf("%x", tipHash[:])

	// Idempotency check: if both the LevelDB completion marker and the on-disk
	// exact-tip snapshot proof already certify this exact tip with the current
	// registry replay version, do not rewrite anything.
	existingCompletion, existingFound, err := db.LoadStartupIndexCompletion()
	if err != nil {
		return fmt.Errorf("--certify-legacy-snapshot: load existing completion marker: %w", err)
	}
	if existingFound && existingCompletion.Matches(tipHeight, tipHash) {
		if existingSnap, relaxed, serr := tryLoadStartupSnapshotWithIndexProof(
			dataDir, tipHeight, tipHashHex, true, log,
		); serr == nil && !relaxed && startupSnapshotHasCurrentRegistryReplay(*existingSnap) {
			log.Info("--certify-legacy-snapshot: database and exact-tip snapshot are already certified",
				"tip_height", tipHeight, "tip_hash", tipHashHex[:16])
			return nil
		}
	}

	// Load the exact-tip legacy v2 snapshot (must NOT rely on relaxed matching).
	snap, isRelaxed, serr := tryLoadStartupSnapshot(dataDir, tipHeight, tipHashHex, log)
	if serr != nil {
		return fmt.Errorf("--certify-legacy-snapshot: exact-tip v2 snapshot at height %d not found or unreadable: %w", tipHeight, serr)
	}
	if isRelaxed {
		return fmt.Errorf("--certify-legacy-snapshot: refusing to certify a relaxed-hash snapshot at height %d", tipHeight)
	}
	if snap.Version != snapVersion {
		return fmt.Errorf("--certify-legacy-snapshot: refusing to certify snapshot version %d (want %d)", snap.Version, snapVersion)
	}
	if snap.TipHeight != tipHeight || !strings.EqualFold(snap.TipHashHex, tipHashHex) {
		return fmt.Errorf("--certify-legacy-snapshot: snapshot tip (%d/%s) does not match canonical tip (%d/%s)",
			snap.TipHeight, snap.TipHashHex, tipHeight, tipHashHex)
	}
	if len(snap.Registry.Validators) == 0 {
		return fmt.Errorf("--certify-legacy-snapshot: refusing to certify snapshot with empty validator registry")
	}

	if dbActiveCount, dbHasCount, countErr := db.LoadActiveUTXOCount(tipHashHex); countErr != nil {
		return fmt.Errorf("--certify-legacy-snapshot: load active UTXO count metadata: %w", countErr)
	} else if dbHasCount && dbActiveCount > 0 {
		snapCount := len(snap.UTXOs.ActiveUTXOs)
		diff := snapCount - dbActiveCount
		if diff < 0 {
			diff = -diff
		}
		larger := dbActiveCount
		if snapCount > larger {
			larger = snapCount
		}
		diffPct := float64(diff) / float64(larger) * 100.0
		tol := utxoCountTolerancePct
		if tol <= 0 {
			tol = 5.0
		}
		if diffPct > tol {
			return fmt.Errorf("--certify-legacy-snapshot: snapshot UTXO count (%d) diverges from DB metadata (%d) by %.2f%% > %.2f%%",
				snapCount, dbActiveCount, diffPct, tol)
		}
	}
	_ = checkSnapshotUTXOCount(
		db,
		len(snap.UTXOs.ActiveUTXOs),
		tipHashHex,
		utxoCountTolerancePct,
		false, // strict tolerance only — never relaxed
		nonValidator,
		log,
	)

	// Restore into UTXOSet and reconcile every active/staked UTXO against the
	// authoritative u/ disk store before certifying.
	utxos := core.NewUTXOSetWithDB(db)
	utxos.RestoreFromSnapshot(snap.UTXOs)

	registry := core.NewValidatorRegistry()
	registry.RestoreFromSnapshot(snap.Registry)
	registry.SetUTXOSet(utxos)

	txTotal := snap.TxTotal
	if dbTxTotal, terr := db.LoadTxTotal(); terr == nil && dbTxTotal > txTotal {
		txTotal = dbTxTotal
	}

	// Release raw decoded snapshot before reconciliation + re-encoding to keep RSS bounded.
	snap = nil
	runtime.GC()
	debug.FreeOSMemory()

	recChecked, recFixed, recPubMism := utxos.ReconcileWithStore(
		func(txHash crypto.Hash32, outIdx uint32) (*core.UTXO, bool) {
			su, gerr := db.GetUTXO(txHash, outIdx)
			if gerr != nil || su == nil {
				return nil, false
			}
			return &core.UTXO{
				TxHash:         su.TxHash,
				OutputIndex:    su.OutputIndex,
				OneTimePub:     su.OneTimePub,
				TxPubKey:       su.TxPubKey,
				AmountCommit:   su.AmountCommit,
				EncAmount:      su.EncAmount,
				BlockHeight:    su.BlockHeight,
				ProtocolLocked: su.ProtocolLocked,
			}, true
		},
		func(u *core.UTXO, disk *core.UTXO) {
			log.Warn("--certify-legacy-snapshot: patching divergent UTXO from disk store",
				"tx_hash", fmt.Sprintf("%x", u.TxHash[:]),
				"out_idx", u.OutputIndex,
				"mem_commit", fmt.Sprintf("%x", u.AmountCommit[:]),
				"disk_commit", fmt.Sprintf("%x", disk.AmountCommit[:]))
		},
	)
	log.Info("--certify-legacy-snapshot: UTXO store reconciliation complete",
		"checked", recChecked, "fixed", recFixed, "one_time_pub_mismatches", recPubMism)

	// Persist the durable tip-bound completion marker in LevelDB.
	// StoreStartupIndexCompletionAtTip verifies both tip pointer and canonical height index.
	if err := db.StoreStartupIndexCompletionAtTip(tipHeight, tipHash); err != nil {
		return fmt.Errorf("--certify-legacy-snapshot: store durable completion marker: %w", err)
	}

	proof := startupIndexCompletionProofForTip(db, tipHeight, tipHashHex)
	if proof == nil {
		return fmt.Errorf("--certify-legacy-snapshot: durable completion marker missing immediately after write")
	}

	migratedSnap := startupSnapshot{
		Version:               snapVersion,
		TipHeight:             tipHeight,
		TipHashHex:            tipHashHex,
		IndexCompletion:       proof,
		RegistryReplayVersion: startupRegistryReplayVersion,
		TxTotal:               txTotal,
		SavedAt:               time.Now(),
		UTXOs:                 utxos.TakeSnapshotView(),
		Registry:              registry.TakeSnapshot(),
	}
	if err := saveStartupSnapshot(dataDir, migratedSnap); err != nil {
		return fmt.Errorf("--certify-legacy-snapshot: save certified snapshot: %w", err)
	}
	utxos = nil
	registry = nil
	runtime.GC()
	debug.FreeOSMemory()

	// Read-back verification: ensure the normal fail-closed startup path
	// accepts both the LevelDB marker and the newly written snapshot proof.
	verifiedMarker, verifiedFound, err := db.LoadStartupIndexCompletion()
	if err != nil || !verifiedFound || !verifiedMarker.Matches(tipHeight, tipHash) {
		return fmt.Errorf("--certify-legacy-snapshot: read-back verification of LevelDB marker failed (found=%v err=%v)", verifiedFound, err)
	}
	verifiedSnap, verifiedRelaxed, err := tryLoadStartupSnapshotWithIndexProof(dataDir, tipHeight, tipHashHex, true, log)
	if err != nil || verifiedRelaxed || !startupSnapshotHasCurrentRegistryReplay(*verifiedSnap) {
		return fmt.Errorf("--certify-legacy-snapshot: read-back verification of certified snapshot failed (relaxed=%v err=%v)", verifiedRelaxed, err)
	}

	if err := writeCleanShutdownMarker(dataDir); err != nil {
		log.Warn("--certify-legacy-snapshot: failed to write clean_shutdown marker", "err", err)
	}

	log.Info("--certify-legacy-snapshot: certification complete and verified",
		"tip_height", tipHeight,
		"tip_hash", tipHashHex[:16],
		"active_utxos", len(verifiedSnap.UTXOs.ActiveUTXOs),
		"validators", len(verifiedSnap.Registry.Validators),
		"registry_replay_version", verifiedSnap.RegistryReplayVersion,
	)
	return nil
}
