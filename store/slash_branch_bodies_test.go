package store

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

func slashBodySignedBlock(t *testing.T, height uint64, parent crypto.Hash32,
	priv crypto.ValidatorPrivKey, pub crypto.ValidatorPubKey, txs []core.Transaction) *core.Block {
	t.Helper()
	block := &core.Block{
		Header: core.BlockHeader{
			Height:       height,
			PrevHash:     parent,
			Timestamp:    int64(height + 1),
			ValidatorPub: pub,
			MerkleRoot:   core.MerkleRoot(txs),
		},
		Txs: txs,
	}
	if err := block.Header.Sign(priv); err != nil {
		t.Fatal(err)
	}
	return block
}

func commitSlashBodyBlock(t *testing.T, db *DB, block *core.Block) {
	t.Helper()
	raw, err := json.Marshal(block)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CommitRawBlockWithAVM(block.Hash(), block.Header.Height, raw, nil, crypto.Hash32{}); err != nil {
		t.Fatal(err)
	}
}

func TestCanonicalSlashBranchBodyChunksPersistAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if db != nil {
			_ = db.Close()
		}
	}()

	priv, pub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	genesis := slashBodySignedBlock(t, 0, crypto.Hash32{}, priv, pub, nil)
	commitSlashBodyBlock(t, db, genesis)

	candidate := slashBodySignedBlock(t, 1, genesis.Hash(), priv, pub,
		[]core.Transaction{{Extra: make([]byte, core.MaxSlashBranchChunkBytes+17)}})
	var evidenceID crypto.Hash32
	evidenceID[0] = 0x44
	chunks, err := core.SplitSlashBranchBody(evidenceID, *candidate)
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
	canonicalCarrier := slashBodySignedBlock(t, 1, genesis.Hash(), priv, pub, carriers)
	commitSlashBodyBlock(t, db, canonicalCarrier)

	got, err := db.GetCanonicalSlashBranchBody(evidenceID, candidate.Hash())
	if err != nil || got.Hash() != candidate.Hash() {
		t.Fatalf("assemble canonical branch body: err=%v hash=%x", err, got.Hash())
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = nil
	db, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err = db.GetCanonicalSlashBranchBody(evidenceID, candidate.Hash())
	if err != nil || got.Hash() != candidate.Hash() {
		t.Fatalf("reopen lost canonical branch body: err=%v hash=%x", err, got.Hash())
	}
}

func TestCanonicalSlashBranchBodyIgnoresOrphanedCarrier(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	priv, pub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	genesis := slashBodySignedBlock(t, 0, crypto.Hash32{}, priv, pub, nil)
	commitSlashBodyBlock(t, db, genesis)
	candidate := slashBodySignedBlock(t, 1, genesis.Hash(), priv, pub, nil)
	var evidenceID crypto.Hash32
	evidenceID[0] = 0x55
	chunks, err := core.SplitSlashBranchBody(evidenceID, *candidate)
	if err != nil {
		t.Fatal(err)
	}
	chunkRaw, err := chunks[0].MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	orphan := slashBodySignedBlock(t, 1, genesis.Hash(), priv, pub,
		[]core.Transaction{{Version: core.TxVersionSlashEvidenceChunk, Extra: chunkRaw}})
	commitSlashBodyBlock(t, db, orphan)

	replacement := slashBodySignedBlock(t, 1, genesis.Hash(), priv, pub, nil)
	commitSlashBodyBlock(t, db, replacement)
	got, err := db.GetCanonicalSlashBranchBody(evidenceID, candidate.Hash())
	if err == nil || got.Header.Height != 0 || len(got.Txs) != 0 || len(got.Header.ValidatorPub) != 0 {
		t.Fatal("orphaned carrier remained available as canonical evidence")
	}
}

func TestCanonicalSlashBranchBodyRejectsMalformedCarrierAtomically(t *testing.T) {
	db, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	priv, pub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	genesis := slashBodySignedBlock(t, 0, crypto.Hash32{}, priv, pub, nil)
	commitSlashBodyBlock(t, db, genesis)

	bad := slashBodySignedBlock(t, 1, genesis.Hash(), priv, pub,
		[]core.Transaction{{Version: core.TxVersionSlashEvidenceChunk, Extra: []byte("invalid")}})
	raw, err := json.Marshal(bad)
	if err != nil {
		t.Fatal(err)
	}
	err = db.CommitRawBlockWithAVM(bad.Hash(), 1, raw, nil, crypto.Hash32{})
	if err == nil || !strings.Contains(err.Error(), "malformed canonical carrier") {
		t.Fatalf("malformed carrier commit error = %v", err)
	}
	tip, height, err := db.GetTip()
	if err != nil || tip != genesis.Hash() || height != 0 {
		t.Fatalf("failed carrier commit changed canonical tip: hash=%x height=%d err=%v", tip, height, err)
	}
}
