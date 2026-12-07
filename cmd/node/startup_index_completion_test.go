package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/aperod/aperod/config"
	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/store"
)

type failCompletionWriteDB struct {
	*store.DB
	fail bool
}

type failTxIndexStartupDB struct {
	*store.DB
	failPut    bool
	failMarker bool
	failTotal  bool
}

func deferCloseStartupTestResource(t *testing.T, name string, closer interface{ Close() error }) {
	t.Helper()
	if err := closer.Close(); err != nil {
		t.Errorf("close %s: %v", name, err)
	}
}

func (db failTxIndexStartupDB) PutTxIdx(hash crypto.Hash32, height uint64, txIdx int) error {
	if db.failPut {
		return fmt.Errorf("injected transaction-index write failure")
	}
	return db.DB.PutTxIdx(hash, height, txIdx)
}

func (db failTxIndexStartupDB) StoreTxIdxCompleteHeight(height uint64) error {
	if db.failMarker {
		return fmt.Errorf("injected transaction-index marker write failure")
	}
	return db.DB.StoreTxIdxCompleteHeight(height)
}

func (db failTxIndexStartupDB) StoreTxTotal(total int64) error {
	if db.failTotal {
		return fmt.Errorf("injected transaction-total write failure")
	}
	return db.DB.StoreTxTotal(total)
}

func (db failCompletionWriteDB) StoreStartupIndexCompletionAtTip(height uint64, hash crypto.Hash32) error {
	if db.fail {
		return fmt.Errorf("injected completion-marker write failure")
	}
	return db.DB.StoreStartupIndexCompletionAtTip(height, hash)
}

func validateIsolatedIndexRehearsalDir(dataDir string) error {
	dataDirInfo, err := os.Lstat(dataDir)
	if err != nil || !dataDirInfo.IsDir() || dataDirInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("missing or linked rehearsal directory: %s", dataDir)
	}
	cloneMarker := filepath.Join(dataDir, ".aperod-index-rehearsal-clone")
	markerInfo, err := os.Lstat(cloneMarker)
	if err != nil || !markerInfo.Mode().IsRegular() || markerInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("missing or linked isolated-clone marker: %s", dataDir)
	}
	markerBytes, err := os.ReadFile(cloneMarker)
	if err != nil || !bytes.Equal(markerBytes, []byte("isolated-copy-v1\n")) {
		return fmt.Errorf("invalid isolated-clone marker: %s", dataDir)
	}
	dbDir := filepath.Join(dataDir, "chain.db")
	dbInfo, err := os.Lstat(dbDir)
	if err != nil || !dbInfo.IsDir() || dbInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("missing or linked clone database: %s", dataDir)
	}
	currentInfo, err := os.Lstat(filepath.Join(dbDir, "CURRENT"))
	if err != nil || !currentInfo.Mode().IsRegular() || currentInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("missing or linked LevelDB control file: %s", dataDir)
	}
	manifestInfo, err := os.Lstat(filepath.Join(dataDir, "manifest.json"))
	if err != nil || !manifestInfo.Mode().IsRegular() || manifestInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("missing or linked checkpoint manifest: %s", dataDir)
	}
	return nil
}

func TestCurrentChainRehearsalRequiresUnlinkedCloneMarker(t *testing.T) {
	sourceLikeDir := t.TempDir()
	if err := validateIsolatedIndexRehearsalDir(sourceLikeDir); err == nil {
		t.Fatal("directory without a clone marker was accepted")
	}
	if err := os.WriteFile(
		filepath.Join(sourceLikeDir, ".aperod-index-rehearsal-clone"),
		[]byte("isolated-copy-v1\n"), 0o600,
	); err != nil {
		t.Fatalf("write isolated marker: %v", err)
	}
	if err := os.Mkdir(filepath.Join(sourceLikeDir, "chain.db"), 0o700); err != nil {
		t.Fatalf("create clone database directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sourceLikeDir, "chain.db", "CURRENT"), []byte("MANIFEST-1\n"), 0o600); err != nil {
		t.Fatalf("write clone database control file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sourceLikeDir, "manifest.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write clone manifest: %v", err)
	}
	if err := validateIsolatedIndexRehearsalDir(sourceLikeDir); err != nil {
		t.Fatalf("valid isolated clone was rejected: %v", err)
	}
	linkedDir := filepath.Join(t.TempDir(), "linked-clone")
	if err := os.Symlink(sourceLikeDir, linkedDir); err != nil {
		t.Fatalf("create symlink fixture: %v", err)
	}
	if err := validateIsolatedIndexRehearsalDir(linkedDir); err == nil {
		t.Fatal("symlinked rehearsal directory was accepted")
	}
}

func buildIndexTestChain(t *testing.T, count int) []*core.Block {
	t.Helper()
	blocks := make([]*core.Block, count)
	var previous crypto.Hash32
	for height := 0; height < count; height++ {
		block := &core.Block{
			Header: core.BlockHeader{
				Height:     uint64(height),
				PrevHash:   previous,
				MerkleRoot: core.MerkleRoot(nil),
				Timestamp:  int64(height + 1),
			},
		}
		blocks[height] = block
		previous = block.Hash()
	}
	return blocks
}

func completeIndexScanParams(dataDir string, db startupScanDB, genesis, tip *core.Block, height uint64) startupScanParams {
	utxos := core.NewUTXOSet()
	registry := core.NewValidatorRegistry()
	registry.SetUTXOSet(utxos)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	tipHash := tip.Hash()
	return startupScanParams{
		DataDir:                   dataDir,
		TipHeight:                 height,
		TipHashHex:                fmt.Sprintf("%x", tipHash[:]),
		DB:                        db,
		UTXOs:                     utxos,
		Registry:                  registry,
		Log:                       log,
		ForceFullScan:             true,
		RequireCompleteIndex:      true,
		ExpectedGenesisHeaderHash: genesis.Hash(),
		ExpectedGenesisIndexHash:  genesis.Hash(),
		IndexWriteHealthy:         func() bool { return true },
	}
}

func TestCompleteIndexScanAuthenticatesCanonicalIDsDistinctFromHeaderHashes(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "chain.db"))
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer deferCloseStartupTestResource(t, "database", db)

	private, public, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatalf("generate validator key: %v", err)
	}
	genesis := &core.Block{Header: core.BlockHeader{
		Height:       0,
		MerkleRoot:   core.MerkleRoot(nil),
		Timestamp:    1_000_000_000,
		ValidatorPub: public,
	}}
	genesisIndexHash := core.HistoricalHeaderHash(genesis.Header, false, false)
	genesis.Header.Signature, err = private.Sign(genesisIndexHash)
	if err != nil {
		t.Fatalf("sign legacy genesis index hash: %v", err)
	}

	tip := &core.Block{Header: core.BlockHeader{
		Height:       1,
		PrevHash:     genesis.Hash(),
		MerkleRoot:   core.MerkleRoot(nil),
		Timestamp:    1_000_000_001,
		ValidatorPub: public,
		OraclePrice:  42,
		BaseFee:      50,
	}}
	tipIndexHash := core.HistoricalHeaderHash(tip.Header, true, false)
	tip.Header.Signature, err = private.Sign(tipIndexHash)
	if err != nil {
		t.Fatalf("sign historical tip index hash: %v", err)
	}
	if genesisIndexHash == genesis.Hash() || tipIndexHash == tip.Hash() {
		t.Fatal("fixture must distinguish canonical index IDs from current header hashes")
	}
	if err := db.PutRawBlock(genesisIndexHash, 0, mustMarshalBlock(t, genesis)); err != nil {
		t.Fatalf("store legacy genesis body: %v", err)
	}
	if err := db.PutRawBlock(tipIndexHash, 1, mustMarshalBlock(t, tip)); err != nil {
		t.Fatalf("store legacy tip body: %v", err)
	}
	if err := db.PutTip(tipIndexHash, 1); err != nil {
		t.Fatalf("store canonical tip: %v", err)
	}

	dataDir := filepath.Join(t.TempDir(), "node-data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("create snapshot directory: %v", err)
	}
	legacySnapshot := legacySnapshotPath(dataDir, 0)
	if err := os.WriteFile(legacySnapshot, []byte(`{"v":1}`), 0o600); err != nil {
		t.Fatalf("seed legacy recovery snapshot: %v", err)
	}
	params := completeIndexScanParams(dataDir, db, genesis, tip, 1)
	params.TipHashHex = fmt.Sprintf("%x", tipIndexHash[:])
	params.ExpectedGenesisIndexHash = genesisIndexHash
	result, err := runStartupScan(params)
	if err != nil {
		t.Fatalf("strict scan rejected signed historical canonical IDs: %v", err)
	}
	if result.ScanFrom != 0 {
		t.Fatalf("strict scan started at %d, want genesis height 0", result.ScanFrom)
	}
	completion, found, err := db.LoadStartupIndexCompletion()
	if err != nil || !found || completion.TipHeight != 1 || completion.TipHash != tipIndexHash {
		t.Fatalf("completion marker does not bind the canonical index tip: found=%v completion=%+v err=%v",
			found, completion, err)
	}
	txIndexHeight, txIndexFound, txIndexErr := db.LoadTxIdxCompleteHeight()
	if txIndexErr != nil || !txIndexFound || txIndexHeight != 1 {
		t.Fatalf("transaction index does not cover the canonical tip: height=%d found=%v err=%v",
			txIndexHeight, txIndexFound, txIndexErr)
	}
	if _, err := os.Stat(legacySnapshot); err != nil {
		t.Fatalf("successful index migration removed legacy recovery snapshot: %v", err)
	}
}

func TestCompleteIndexScanDoesNotCertifyTransactionIndexWriteFailure(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "chain.db"))
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer deferCloseStartupTestResource(t, "database", db)
	blocks := buildIndexTestChain(t, 2)
	genesis, tip := blocks[0], blocks[1]
	tip.Txs = []core.Transaction{{Version: core.TxVersionBase}}
	tip.Header.MerkleRoot = core.MerkleRoot(tip.Txs)
	for _, block := range []*core.Block{genesis, tip} {
		if err := db.PutRawBlock(block.Hash(), block.Header.Height, mustMarshalBlock(t, block)); err != nil {
			t.Fatalf("store block %d: %v", block.Header.Height, err)
		}
	}
	if err := db.PutTip(tip.Hash(), 1); err != nil {
		t.Fatalf("store tip: %v", err)
	}
	dataDir := filepath.Join(t.TempDir(), "node-data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("create snapshot directory: %v", err)
	}
	wrapped := failTxIndexStartupDB{DB: db, failPut: true}
	params := completeIndexScanParams(dataDir, wrapped, genesis, tip, 1)
	if _, err := runStartupScan(params); err == nil {
		t.Fatal("transaction-index write failure was accepted")
	}
	if _, found, err := db.LoadStartupIndexCompletion(); err != nil || found {
		t.Fatalf("transaction-index failure published startup completion: found=%v err=%v", found, err)
	}
	if _, found, err := db.LoadTxIdxCompleteHeight(); err != nil || found {
		t.Fatalf("transaction-index failure published coverage: found=%v err=%v", found, err)
	}
}

func TestCompleteIndexScanDoesNotCertifyTransactionIndexMarkerFailure(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "chain.db"))
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer deferCloseStartupTestResource(t, "database", db)
	blocks := buildIndexTestChain(t, 2)
	genesis, tip := blocks[0], blocks[1]
	tip.Txs = []core.Transaction{{Version: core.TxVersionBase}}
	tip.Header.MerkleRoot = core.MerkleRoot(tip.Txs)
	for _, block := range []*core.Block{genesis, tip} {
		if err := db.PutRawBlock(block.Hash(), block.Header.Height, mustMarshalBlock(t, block)); err != nil {
			t.Fatalf("store block %d: %v", block.Header.Height, err)
		}
	}
	if err := db.PutTip(tip.Hash(), 1); err != nil {
		t.Fatalf("store tip: %v", err)
	}
	dataDir := filepath.Join(t.TempDir(), "node-data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("create snapshot directory: %v", err)
	}
	wrapped := failTxIndexStartupDB{DB: db, failMarker: true}
	params := completeIndexScanParams(dataDir, wrapped, genesis, tip, 1)
	if _, err := runStartupScan(params); err == nil {
		t.Fatal("transaction-index marker failure was accepted")
	}
	if _, found, err := db.LoadStartupIndexCompletion(); err != nil || found {
		t.Fatalf("transaction-index marker failure published startup completion: found=%v err=%v", found, err)
	}
	if _, found, err := db.LoadTxIdxCompleteHeight(); err != nil || found {
		t.Fatalf("failed transaction-index marker was persisted: found=%v err=%v", found, err)
	}
}

func TestCompleteIndexScanDoesNotCertifyTransactionTotalWriteFailure(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "chain.db"))
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer deferCloseStartupTestResource(t, "database", db)
	blocks := buildIndexTestChain(t, 2)
	genesis, tip := blocks[0], blocks[1]
	for _, block := range []*core.Block{genesis, tip} {
		if err := db.PutRawBlock(block.Hash(), block.Header.Height, mustMarshalBlock(t, block)); err != nil {
			t.Fatalf("store block %d: %v", block.Header.Height, err)
		}
	}
	if err := db.PutTip(tip.Hash(), 1); err != nil {
		t.Fatalf("store tip: %v", err)
	}
	dataDir := filepath.Join(t.TempDir(), "node-data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("create snapshot directory: %v", err)
	}
	wrapped := failTxIndexStartupDB{DB: db, failTotal: true}
	params := completeIndexScanParams(dataDir, wrapped, genesis, tip, 1)
	if _, err := runStartupScan(params); err == nil {
		t.Fatal("transaction-total write failure was accepted")
	}
	if _, found, err := db.LoadStartupIndexCompletion(); err != nil || found {
		t.Fatalf("transaction-total failure published startup completion: found=%v err=%v", found, err)
	}
}

func TestCompleteIndexMigrationIgnoresLegacySnapshotsAndRestartsFailClosed(t *testing.T) {
	root := t.TempDir()
	dbPath := filepath.Join(root, "chain.db")
	dataDir := filepath.Join(root, "node-data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("create data dir: %v", err)
	}

	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	blocks := buildIndexTestChain(t, 3)
	for height := 0; height < 2; height++ {
		if err := db.PutRawBlock(blocks[height].Hash(), uint64(height), mustMarshalBlock(t, blocks[height])); err != nil {
			t.Fatalf("PutRawBlock %d: %v", height, err)
		}
	}
	if err := db.PutTip(blocks[2].Hash(), 2); err != nil {
		t.Fatalf("PutTip: %v", err)
	}

	legacy := startupSnapshot{
		Version:    snapVersion,
		TipHeight:  1,
		TipHashHex: fmt.Sprintf("%x", blocks[1].Hash()),
	}
	if err := saveStartupSnapshot(dataDir, legacy); err != nil {
		t.Fatalf("save legacy snapshot fixture: %v", err)
	}
	params := completeIndexScanParams(dataDir, db, blocks[0], blocks[2], 2)
	result, err := runStartupScan(params)
	if err == nil {
		t.Fatal("expected missing canonical block to stop the rebuild")
	}
	if result.ScanFrom != 0 {
		t.Fatalf("legacy snapshot was used: scan started at %d, want genesis", result.ScanFrom)
	}
	if completion, found, loadErr := db.LoadStartupIndexCompletion(); loadErr != nil || found {
		t.Fatalf("failed scan published a completion marker: found=%v completion=%+v err=%v",
			found, completion, loadErr)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close after interrupted scan: %v", err)
	}

	// Reopen the same copy after repairing the test fixture. The migration still
	// starts at genesis; it must not treat the old snapshot as index proof.
	db, err = store.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen database: %v", err)
	}
	if err := db.PutRawBlock(blocks[2].Hash(), 2, mustMarshalBlock(t, blocks[2])); err != nil {
		t.Fatalf("restore final block body: %v", err)
	}
	if err := db.ResetStartupDerivedIndexes(); err != nil {
		t.Fatalf("reset partial derived indexes: %v", err)
	}

	params = completeIndexScanParams(dataDir, failCompletionWriteDB{DB: db, fail: true},
		blocks[0], blocks[2], 2)
	result, err = runStartupScan(params)
	if err == nil {
		t.Fatal("expected injected completion-marker failure")
	}
	if result.ScanFrom != 0 {
		t.Fatalf("restart did not scan from genesis: scan started at %d", result.ScanFrom)
	}
	if completion, found, loadErr := db.LoadStartupIndexCompletion(); loadErr != nil || found {
		t.Fatalf("failed marker write published a completion marker: found=%v completion=%+v err=%v",
			found, completion, loadErr)
	}
	if saved := tryLoadSnapshotFile(snapshotPath(dataDir, 2), 2); saved == nil ||
		!startupSnapshotHasExactIndexProof(*saved, 2, fmt.Sprintf("%x", blocks[2].Hash())) {
		t.Fatalf("expected proof-bearing snapshot before injected marker failure, got %+v", saved)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close after marker failure: %v", err)
	}

	// A process restart must ignore even a proof-bearing file unless the
	// durable LevelDB marker agrees. The forced recovery pass rebuilds and then
	// publishes both in the safe order.
	db, err = store.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen before successful rebuild: %v", err)
	}
	defer deferCloseStartupTestResource(t, "database", db)
	if err := db.ResetStartupDerivedIndexes(); err != nil {
		t.Fatalf("reset after restart: %v", err)
	}
	params = completeIndexScanParams(dataDir, db, blocks[0], blocks[2], 2)
	result, err = runStartupScan(params)
	if err != nil {
		t.Fatalf("complete rebuild after restart: %v", err)
	}
	if result.ScanFrom != 0 {
		t.Fatalf("proof-bearing snapshot was trusted without marker: scan started at %d", result.ScanFrom)
	}
	completion, found, err := db.LoadStartupIndexCompletion()
	if err != nil || !found || !completion.Matches(2, blocks[2].Hash()) {
		t.Fatalf("completion marker missing after successful rebuild: found=%v completion=%+v err=%v",
			found, completion, err)
	}
	saved := tryLoadSnapshotFile(snapshotPath(dataDir, 2), 2)
	if saved == nil || !startupSnapshotHasExactIndexProof(*saved, 2, fmt.Sprintf("%x", blocks[2].Hash())) {
		t.Fatalf("final snapshot lacks the exact index proof: %+v", saved)
	}
}

func TestStartupSnapshotIndexProofMustMatchBothTipFields(t *testing.T) {
	hash := fmt.Sprintf("%064x", 7)
	snap := startupSnapshot{
		TipHeight:  12,
		TipHashHex: hash,
		IndexCompletion: &startupIndexCompletionProof{
			Version:   1,
			TipHeight: 12,
			TipHash:   hash,
		},
	}
	if !startupSnapshotHasExactIndexProof(snap, 12, hash) {
		t.Fatal("matching proof was rejected")
	}
	for name, mutate := range map[string]func(*startupSnapshot){
		"legacy":        func(s *startupSnapshot) { s.IndexCompletion = nil },
		"wrong height":  func(s *startupSnapshot) { s.IndexCompletion.TipHeight++ },
		"wrong hash":    func(s *startupSnapshot) { s.IndexCompletion.TipHash = fmt.Sprintf("%064x", 8) },
		"wrong version": func(s *startupSnapshot) { s.IndexCompletion.Version++ },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := snap
			proof := *snap.IndexCompletion
			candidate.IndexCompletion = &proof
			mutate(&candidate)
			if startupSnapshotHasExactIndexProof(candidate, 12, hash) {
				t.Fatal("mismatched or legacy proof was trusted")
			}
		})
	}
}

func TestCompleteIndexScanDoesNotCertifyCallbackFailure(t *testing.T) {
	root := t.TempDir()
	db, err := store.Open(filepath.Join(root, "chain.db"))
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer deferCloseStartupTestResource(t, "database", db)
	blocks := buildIndexTestChain(t, 2)
	for height := range blocks {
		if err := db.PutRawBlock(blocks[height].Hash(), uint64(height), mustMarshalBlock(t, blocks[height])); err != nil {
			t.Fatalf("PutRawBlock %d: %v", height, err)
		}
	}
	if err := db.PutTip(blocks[1].Hash(), 1); err != nil {
		t.Fatalf("PutTip: %v", err)
	}

	params := completeIndexScanParams(filepath.Join(root, "node-data"), db, blocks[0], blocks[1], 1)
	if err := os.MkdirAll(params.DataDir, 0o700); err != nil {
		t.Fatalf("create data dir: %v", err)
	}
	params.IndexWriteHealthy = func() bool { return false }
	if _, err := runStartupScan(params); err == nil {
		t.Fatal("expected callback failure to stop completion")
	}
	if completion, found, err := db.LoadStartupIndexCompletion(); err != nil || found {
		t.Fatalf("callback failure was certified: found=%v completion=%+v err=%v",
			found, completion, err)
	}
}

type startupIndexRehearsalInputs struct {
	GenesisFile                     string   `json:"genesis_file"`
	MainnetBootstrapFile            string   `json:"mainnet_bootstrap_file"`
	LPoDMigrationFile               string   `json:"lpod_migration_file"`
	ValidatorAuthorityForkFile      string   `json:"validator_authority_fork_file"`
	ValidatorAuthorityForkSHA256    string   `json:"validator_authority_fork_sha256"`
	LPoDV3TrustAuthorities          []string `json:"lpod_v3_trust_authorities"`
	StakeKeyImageV4ActivationHeight uint64   `json:"stake_key_image_v4_activation_height"`
}

type startupIndexRehearsalManifest struct {
	Success   bool   `json:"success"`
	TipHash   string `json:"tip_hash"`
	TipHeight uint64 `json:"tip_height"`
}

// This opt-in integration test injects a startup failure, reopens the database,
// then completes a strict rebuild on an isolated current Mainnet checkpoint.
// It never connects to a node or reads production credentials.
func TestCurrentMainnetCopyFailsClosedAcrossRestartAndRebuilds(t *testing.T) {
	dataDir := os.Getenv("APEROD_INDEX_REHEARSAL_DATA_DIR")
	inputsPath := os.Getenv("APEROD_INDEX_REHEARSAL_INPUTS")
	if dataDir == "" || inputsPath == "" {
		t.Skip("set APEROD_INDEX_REHEARSAL_DATA_DIR and APEROD_INDEX_REHEARSAL_INPUTS for isolated current-chain rehearsal")
	}
	if err := validateIsolatedIndexRehearsalDir(dataDir); err != nil {
		t.Fatalf("refusing to mutate a non-isolated clone: %v", err)
	}
	inputBytes, err := os.ReadFile(inputsPath)
	if err != nil {
		t.Fatalf("read sanitized rehearsal inputs: %v", err)
	}
	var inputs startupIndexRehearsalInputs
	if err := json.Unmarshal(inputBytes, &inputs); err != nil {
		t.Fatalf("decode sanitized rehearsal inputs: %v", err)
	}
	if inputs.GenesisFile == "" || inputs.MainnetBootstrapFile == "" ||
		inputs.LPoDMigrationFile == "" || inputs.ValidatorAuthorityForkFile == "" {
		t.Fatal("rehearsal inputs must identify genesis, signed anchors, migration witness, and authority fork")
	}

	dbPath := filepath.Join(dataDir, "chain.db")
	manifestPath := filepath.Join(dataDir, "manifest.json")
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read logical checkpoint manifest: %v", err)
	}
	var manifest startupIndexRehearsalManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil || !manifest.Success {
		t.Fatalf("invalid logical checkpoint manifest: success=%v err=%v", manifest.Success, err)
	}

	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open isolated chain copy: %v", err)
	}
	defer deferCloseStartupTestResource(t, "database", db)
	tipHash, tipHeight, err := db.GetTip()
	if err != nil {
		t.Fatalf("read copied chain tip: %v", err)
	}
	if tipHeight != manifest.TipHeight || fmt.Sprintf("%x", tipHash[:]) != manifest.TipHash {
		t.Fatalf("copied chain tip does not match checkpoint manifest")
	}
	signedMainnet, err := verifyStartupMainnetAnchors(db, inputs.MainnetBootstrapFile)
	if err != nil {
		t.Fatalf("verify signed Mainnet anchors on isolated copy: %v", err)
	}

	genesisConfig, err := core.LoadGenesis(inputs.GenesisFile)
	if err != nil {
		t.Fatalf("load canonical Mainnet genesis config: %v", err)
	}
	validators, err := buildValidatorList(config.Mainnet, true, genesisConfig.Validators, nil)
	if err != nil {
		t.Fatalf("decode canonical Mainnet validators: %v", err)
	}
	genesisRaw, err := db.GetRawBlockByHeight(0)
	if err != nil || genesisRaw == nil {
		t.Fatalf("read copied genesis block: raw=%v err=%v", genesisRaw != nil, err)
	}
	var genesis core.Block
	if err := json.Unmarshal(genesisRaw, &genesis); err != nil {
		t.Fatalf("decode copied genesis block: %v", err)
	}
	var canonicalGenesisHash crypto.Hash32
	genesisHashBytes, err := hex.DecodeString(signedMainnet.Statement.GenesisHeaderHash)
	if err != nil || len(genesisHashBytes) != len(canonicalGenesisHash) {
		t.Fatalf("signed Mainnet genesis header hash is malformed")
	}
	copy(canonicalGenesisHash[:], genesisHashBytes)
	if genesis.Hash() != canonicalGenesisHash {
		t.Fatal("copied genesis differs from the signed Mainnet genesis anchor")
	}
	var canonicalGenesisIndexHash crypto.Hash32
	genesisIndexBytes, err := hex.DecodeString(signedMainnet.Statement.GenesisIndexHash)
	if err != nil || len(genesisIndexBytes) != len(canonicalGenesisIndexHash) {
		t.Fatalf("signed Mainnet genesis index hash is malformed")
	}
	copy(canonicalGenesisIndexHash[:], genesisIndexBytes)
	chain := core.NewChain()
	if err := chain.SetGenesis(&genesis); err != nil {
		t.Fatalf("seed chain genesis: %v", err)
	}

	consensusConfig := config.ConsensusConfig{
		ValidatorAuthorityForkFile:   inputs.ValidatorAuthorityForkFile,
		ValidatorAuthorityForkSHA256: inputs.ValidatorAuthorityForkSHA256,
		LPoDMigrationFile:            inputs.LPoDMigrationFile,
		LPoDV3TrustAuthorities:       inputs.LPoDV3TrustAuthorities,
	}
	authorityFork, err := loadValidatorAuthorityFork(consensusConfig)
	if err != nil {
		t.Fatalf("load pinned validator authority fork: %v", err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	buildRegistry := func(db *store.DB, utxos *core.UTXOSet) (*core.ValidatorRegistry, error) {
		lpodMigration, err := loadLPoDMigration(
			inputs.LPoDMigrationFile, db, chain, validators, genesisConfig.Validators,
			nil, inputs.LPoDV3TrustAuthorities,
		)
		if err != nil {
			return nil, fmt.Errorf("verify pinned LPoD migration: %w", err)
		}
		registry := core.NewValidatorRegistry()
		registry.SetUTXOSet(utxos)
		if lpodMigration != nil && lpodMigration.PositionLifecycleVersion == 1 {
			if err := registry.ConfigureStakeWithdrawalV2(lpodMigration.Genesis, lpodMigration.Height); err != nil {
				return nil, fmt.Errorf("configure stake-withdrawal replay: %w", err)
			}
		}
		if inputs.StakeKeyImageV4ActivationHeight != 0 {
			if err := registry.ConfigureStakeKeyImageV4(inputs.StakeKeyImageV4ActivationHeight); err != nil {
				return nil, fmt.Errorf("configure stake key-image replay: %w", err)
			}
		}
		if authorityFork != nil {
			if err := registry.ConfigureSignatureAuthority(authorityFork, tipHeight+1); err != nil {
				return nil, fmt.Errorf("configure signed validator-authority replay: %w", err)
			}
		}
		registry.InitFromGenesis(validators, core.MinStakeNAPR*10)
		return registry, nil
	}

	if err := db.ResetStartupDerivedIndexes(); err != nil {
		t.Fatalf("reset derived indexes on isolated clone: %v", err)
	}
	if err := db.RepairHeightIndex(0, crypto.Hash32{0xff}); err != nil {
		t.Fatalf("inject first-height failure into isolated clone: %v", err)
	}
	failedUTXOs := core.NewUTXOSetWithDB(db)
	failedRegistry, err := buildRegistry(db, failedUTXOs)
	if err != nil {
		t.Fatalf("prepare failed-start rehearsal: %v", err)
	}
	var failedIndexWrite atomic.Bool
	wireStartupUTXOIndexCallbacks(failedUTXOs, db, log, &failedIndexWrite)
	failedParams := startupScanParams{
		DataDir:                   dataDir,
		TipHeight:                 tipHeight,
		TipHashHex:                fmt.Sprintf("%x", tipHash[:]),
		DB:                        db,
		UTXOs:                     failedUTXOs,
		Registry:                  failedRegistry,
		Log:                       log,
		ForceFullScan:             true,
		RequireCompleteIndex:      true,
		ExpectedGenesisHeaderHash: canonicalGenesisHash,
		ExpectedGenesisIndexHash:  canonicalGenesisIndexHash,
		IndexWriteHealthy:         func() bool { return !failedIndexWrite.Load() },
	}
	if _, scanErr := runStartupScan(failedParams); scanErr == nil {
		t.Fatal("injected broken genesis index was accepted by strict rebuild")
	}
	if completion, found, markerErr := db.LoadStartupIndexCompletion(); markerErr != nil || found {
		t.Fatalf("failed first startup left a completion marker: found=%v completion=%+v err=%v",
			found, completion, markerErr)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close after injected startup failure: %v", err)
	}
	db, err = store.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen isolated clone after startup failure: %v", err)
	}
	defer deferCloseStartupTestResource(t, "database", db)
	if completion, found, markerErr := db.LoadStartupIndexCompletion(); markerErr != nil || found {
		t.Fatalf("restart trusted indexes after failed startup: found=%v completion=%+v err=%v",
			found, completion, markerErr)
	}
	if err := db.RepairHeightIndex(0, canonicalGenesisIndexHash); err != nil {
		t.Fatalf("restore canonical genesis index on isolated clone: %v", err)
	}
	if _, err := verifyStartupMainnetAnchors(db, inputs.MainnetBootstrapFile); err != nil {
		t.Fatalf("reverify signed anchors after isolated restart: %v", err)
	}
	if err := db.ResetStartupDerivedIndexes(); err != nil {
		t.Fatalf("reset partial indexes after restart: %v", err)
	}
	utxos := core.NewUTXOSetWithDB(db)
	var indexWriteFailed atomic.Bool
	wireStartupUTXOIndexCallbacks(utxos, db, log, &indexWriteFailed)
	registry, err := buildRegistry(db, utxos)
	if err != nil {
		t.Fatalf("prepare successful restart: %v", err)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("prepare isolated snapshot directory: %v", err)
	}
	progressFile, err := os.OpenFile(
		filepath.Join(dataDir, "startup-index-rebuild-progress.log"),
		os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600,
	)
	if err != nil {
		t.Fatalf("open isolated progress receipt: %v", err)
	}
	defer deferCloseStartupTestResource(t, "progress receipt", progressFile)
	params := startupScanParams{
		DataDir:                   dataDir,
		TipHeight:                 tipHeight,
		TipHashHex:                fmt.Sprintf("%x", tipHash[:]),
		DB:                        db,
		UTXOs:                     utxos,
		Registry:                  registry,
		Log:                       log,
		ForceFullScan:             true,
		RequireCompleteIndex:      true,
		ExpectedGenesisHeaderHash: canonicalGenesisHash,
		ExpectedGenesisIndexHash:  canonicalGenesisIndexHash,
		IndexWriteHealthy:         func() bool { return !indexWriteFailed.Load() },
		SetSyncProgress: func(scanned, total uint64) {
			if scanned%100_000 == 0 || scanned == total {
				_, _ = fmt.Fprintf(progressFile, "scanned=%d tip=%d\n", scanned, total)
				_ = progressFile.Sync()
			}
		},
	}
	result, scanErr := runStartupScan(params)
	if scanErr != nil {
		t.Fatalf("strict rebuild failed on isolated current chain: %v", scanErr)
	}
	if result.ScanFrom != 0 {
		t.Fatalf("current-copy rebuild started at %d, want genesis height 0", result.ScanFrom)
	}
	completion, found, err := db.LoadStartupIndexCompletion()
	if err != nil || !found || !completion.Matches(tipHeight, tipHash) {
		t.Fatalf("current-copy marker is not bound to the copied tip: found=%v completion=%+v err=%v",
			found, completion, err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close successfully rebuilt isolated copy: %v", err)
	}
	reopened, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen successfully rebuilt isolated copy: %v", err)
	}
	defer deferCloseStartupTestResource(t, "reopened database", reopened)
	restartedMarker, found, err := reopened.LoadStartupIndexCompletion()
	if err != nil || !found || !restartedMarker.Matches(tipHeight, tipHash) {
		t.Fatalf("restart did not preserve exact tip-bound marker: found=%v completion=%+v err=%v",
			found, restartedMarker, err)
	}
	snapshot, _, err := tryLoadStartupSnapshotWithIndexProof(
		dataDir, tipHeight, manifest.TipHash, true, log,
	)
	if err != nil || snapshot == nil {
		t.Fatalf("restart could not load the proof-bearing snapshot: snapshot=%v err=%v",
			snapshot != nil, err)
	}
}

func mustMarshalBlock(t *testing.T, block *core.Block) []byte {
	t.Helper()
	raw, err := json.Marshal(block)
	if err != nil {
		t.Fatalf("marshal block: %v", err)
	}
	return raw
}
