package main

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/store"
)

type startupScanFailingDB struct {
	*store.DB
	putUTXOErr             error
	markKeyImageSpentErr   error
	putStakeBlockHeightErr error
}

func (db *startupScanFailingDB) PutUTXO(txHash crypto.Hash32, outIdx uint32, u *store.StoredUTXO) error {
	if db.putUTXOErr != nil {
		return db.putUTXOErr
	}
	return db.DB.PutUTXO(txHash, outIdx, u)
}

func (db *startupScanFailingDB) MarkKeyImageSpent(ki crypto.KeyImage) error {
	if db.markKeyImageSpentErr != nil {
		return db.markKeyImageSpentErr
	}
	return db.DB.MarkKeyImageSpent(ki)
}

func (db *startupScanFailingDB) PutStakeBlockHeight(height uint64) error {
	if db.putStakeBlockHeightErr != nil {
		return db.putStakeBlockHeightErr
	}
	return db.DB.PutStakeBlockHeight(height)
}

func replaceStartupScanFixtureTip(t *testing.T, db *store.DB, block *core.Block, priv crypto.ValidatorPrivKey) {
	t.Helper()
	block.Header.MerkleRoot = core.MerkleRoot(block.Txs)
	if err := block.Header.Sign(priv); err != nil {
		t.Fatalf("sign fixture block: %v", err)
	}
	raw, err := json.Marshal(block)
	if err != nil {
		t.Fatalf("marshal fixture block: %v", err)
	}
	hash := block.Hash()
	if err := db.PutRawBlock(hash, block.Header.Height, raw); err != nil {
		t.Fatalf("replace fixture block: %v", err)
	}
	if err := db.PutTip(hash, block.Header.Height); err != nil {
		t.Fatalf("update fixture tip: %v", err)
	}
}

func runStartupScanWithFailingDB(t *testing.T, dataDir string, db *startupScanFailingDB, blocks []*core.Block, registry *core.ValidatorRegistry) error {
	t.Helper()
	tip := blocks[len(blocks)-1]
	utxos := core.NewUTXOSet()
	if registry == nil {
		registry = core.NewValidatorRegistry()
	}
	registry.SetUTXOSet(utxos)
	var wg sync.WaitGroup
	_, err := runStartupScan(startupScanParams{
		DataDir:       dataDir,
		TipHeight:     tip.Header.Height,
		TipHashHex:    hex32FP(tip.Hash()),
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
		if _, statErr := os.Stat(snapshotPath(dataDir, tip.Header.Height)); statErr == nil {
			t.Fatal("scan persisted a tip snapshot after a required index write failed")
		} else if !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("stat tip snapshot after failed scan: %v", statErr)
		}
	}
	return err
}

func TestStartupScanFailsClosedOnUTXOWriteError(t *testing.T) {
	dir := t.TempDir()
	db, blocks, priv, _ := buildChainFP(t, dir, 1)

	blocks[1].Txs = []core.Transaction{{
		Version: core.TxVersionBase,
		Outputs: []core.Output{{OneTimePub: crypto.Point32{1}, TxPubKey: crypto.Point32{2}}},
	}}
	replaceStartupScanFixtureTip(t, db, blocks[1], priv)

	writeErr := errors.New("injected UTXO write failure")
	err := runStartupScanWithFailingDB(t, dir, &startupScanFailingDB{DB: db, putUTXOErr: writeErr}, blocks, nil)
	if !errors.Is(err, writeErr) || !strings.Contains(err.Error(), "persist UTXO") {
		t.Fatalf("scan error = %v, want contextual UTXO persistence error", err)
	}
}

func TestStartupScanFailsClosedOnKeyImageWriteError(t *testing.T) {
	dir := t.TempDir()
	db, blocks, priv, _ := buildChainFP(t, dir, 1)

	keys, err := crypto.GenerateWalletKeys()
	if err != nil {
		t.Fatalf("GenerateWalletKeys: %v", err)
	}
	keyImage, err := crypto.ComputeKeyImage(keys.Spend.Private, keys.Spend.Public)
	if err != nil {
		t.Fatalf("ComputeKeyImage: %v", err)
	}
	blocks[1].Txs = []core.Transaction{{
		Version: core.TxVersionCLSAG,
		Inputs:  []core.RingInput{{KeyImage: keyImage}},
	}}
	replaceStartupScanFixtureTip(t, db, blocks[1], priv)

	writeErr := errors.New("injected key-image write failure")
	err = runStartupScanWithFailingDB(t, dir, &startupScanFailingDB{DB: db, markKeyImageSpentErr: writeErr}, blocks, nil)
	if !errors.Is(err, writeErr) || !strings.Contains(err.Error(), "persist key image") {
		t.Fatalf("scan error = %v, want contextual key-image persistence error", err)
	}
}

func TestStartupScanFailsClosedOnStakeIndexWriteError(t *testing.T) {
	dir := t.TempDir()
	db, blocks, priv, pub := buildChainFP(t, dir, 1)

	signature, err := priv.Sign(core.StakeSignMsg(core.StakeWithdraw, pub, 0))
	if err != nil {
		t.Fatalf("sign withdrawal: %v", err)
	}
	extra, err := core.EncodeStakeExtra(core.StakeWithdraw, pub, 0, signature)
	if err != nil {
		t.Fatalf("encode withdrawal: %v", err)
	}
	blocks[1].Txs = []core.Transaction{{Version: core.TxVersionStake, Extra: extra}}
	replaceStartupScanFixtureTip(t, db, blocks[1], priv)

	registry := core.NewValidatorRegistry()
	registry.InitFromGenesis([]crypto.ValidatorPubKey{pub}, core.MinStakeNAPR*10)
	writeErr := errors.New("injected stake-block index write failure")
	err = runStartupScanWithFailingDB(t, dir, &startupScanFailingDB{DB: db, putStakeBlockHeightErr: writeErr}, blocks, registry)
	if !errors.Is(err, writeErr) || !strings.Contains(err.Error(), "persist stake-block index") {
		t.Fatalf("scan error = %v, want contextual stake-index persistence error", err)
	}
}

func TestStartupScanDBInterfaceHasProductionStoreImplementation(t *testing.T) {
	var _ startupScanDB = (*store.DB)(nil)
}
