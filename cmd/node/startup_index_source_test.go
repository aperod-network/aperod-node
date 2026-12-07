package main

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/store"
)

func TestStartupIndexSourceRejectsBeforeResetAndPreservesOnReopen(t *testing.T) {
	for _, name := range []string{"valid", "wrong-parent", "wrong-body-key", "wrong-genesis", "missing-genesis", "wrong-tip", "genesis-only", "wrong-genesis-parent"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "chain.db")
			db, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if db != nil {
					deferCloseStartupTestResource(t, "database", db)
				}
			}()
			genesis := core.Block{Header: core.BlockHeader{Timestamp: 1, MerkleRoot: core.MerkleRoot(nil)}}
			genesisAnchor := genesis.Hash()
			if name == "wrong-genesis-parent" {
				genesis.Header.PrevHash = crypto.HashStr("not genesis")
				genesisAnchor = genesis.Hash()
			}
			child := core.Block{Header: core.BlockHeader{Height: 1, Timestamp: 2, PrevHash: genesis.Hash(), MerkleRoot: core.MerkleRoot(nil)}}
			if name == "wrong-parent" {
				child.Header.PrevHash = crypto.HashStr("another parent")
			}
			put := func(block core.Block, key crypto.Hash32) {
				t.Helper()
				raw, marshalErr := json.Marshal(block)
				if marshalErr != nil {
					t.Fatal(marshalErr)
				}
				if putErr := db.PutRawBlock(key, block.Header.Height, raw); putErr != nil {
					t.Fatal(putErr)
				}
			}
			if name != "missing-genesis" {
				put(genesis, genesis.Hash())
			}
			height, tip := uint64(1), child.Hash()
			if name == "wrong-body-key" {
				tip = crypto.HashStr("incorrect body key")
			}
			if name == "genesis-only" {
				height, tip = 0, genesis.Hash()
			} else {
				put(child, tip)
			}
			if err := db.PutTip(tip, height); err != nil {
				t.Fatal(err)
			}
			if err := db.StoreTxIdxCompleteHeight(height); err != nil {
				t.Fatal(err)
			}
			expectedTip := tip
			if name == "wrong-tip" {
				expectedTip = crypto.HashStr("another tip")
			}
			if name == "wrong-genesis" {
				genesisAnchor = crypto.HashStr("another genesis")
			}
			err = preflightStartupIndexSource(db, height, expectedTip, genesisAnchor, genesisAnchor,
				func(pub crypto.ValidatorPubKey, _ uint64) crypto.ValidatorPubKey { return pub })
			valid := name == "valid" || name == "genesis-only"
			if (err == nil) != valid {
				t.Fatalf("valid=%v preflight error=%v", valid, err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			db = nil
			reopened, err := store.OpenReadOnly(path)
			if err != nil {
				t.Fatal(err)
			}
			defer deferCloseStartupTestResource(t, "reopened database", reopened)
			marker, found, err := reopened.LoadTxIdxCompleteHeight()
			if err != nil || !found || marker != height {
				t.Fatalf("legacy index marker changed: %d %v %v", marker, found, err)
			}
			gotTip, gotHeight, err := reopened.GetTip()
			if err != nil || gotTip != tip || gotHeight != height {
				t.Fatalf("tip changed: %x %d %v", gotTip, gotHeight, err)
			}
		})
	}
}

type startupIndexSourceFaultDB struct {
	startupIndexSourceDB
	readErr   bool
	indexErr  bool
	tipCalls  int
	tipErr    bool
	changeTip bool
}

func (db *startupIndexSourceFaultDB) GetRawBlockByHeight(height uint64) ([]byte, error) {
	if db.readErr {
		return nil, errors.New("injected block read failure")
	}
	return db.startupIndexSourceDB.GetRawBlockByHeight(height)
}

func (db *startupIndexSourceFaultDB) GetBlockHashByHeight(height uint64) (crypto.Hash32, error) {
	if db.indexErr {
		return crypto.Hash32{}, errors.New("injected index read failure")
	}
	return db.startupIndexSourceDB.GetBlockHashByHeight(height)
}

func (db *startupIndexSourceFaultDB) GetTip() (crypto.Hash32, uint64, error) {
	db.tipCalls++
	if db.tipErr {
		return crypto.Hash32{}, 0, errors.New("injected tip read failure")
	}
	hash, height, err := db.startupIndexSourceDB.GetTip()
	if db.changeTip && db.tipCalls == 2 {
		hash = crypto.HashStr("tip changed during source preflight")
	}
	return hash, height, err
}

func TestStartupIndexSourcePreservesReadErrorsAndDetectsTipChange(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "chain.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer deferCloseStartupTestResource(t, "database", db)
	block := core.Block{Header: core.BlockHeader{Timestamp: 1}}
	raw, err := json.Marshal(block)
	if err != nil {
		t.Fatal(err)
	}
	hash := block.Hash()
	if err := db.PutRawBlock(hash, 0, raw); err != nil {
		t.Fatal(err)
	}
	if err := db.PutTip(hash, 0); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"block", "index", "tip", "change"} {
		t.Run(name, func(t *testing.T) {
			fault := &startupIndexSourceFaultDB{startupIndexSourceDB: db,
				readErr: name == "block", indexErr: name == "index", tipErr: name == "tip", changeTip: name == "change"}
			err := preflightStartupIndexSource(fault, 0, hash, hash, hash,
				func(pub crypto.ValidatorPubKey, _ uint64) crypto.ValidatorPubKey { return pub })
			if err == nil {
				t.Fatal("source error was accepted")
			}
			if name != "change" && !strings.Contains(err.Error(), "injected") {
				t.Fatalf("original read error lost: %v", err)
			}
		})
	}
}

func TestStartupIndexSourceAcceptsAuthenticatedHistoricalParentEncodings(t *testing.T) {
	private, public, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	_, wrongAuthority, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	genesis := core.Block{Header: core.BlockHeader{
		Timestamp: 1, ValidatorPub: public, OraclePrice: 42, BaseFee: 50,
		MerkleRoot: core.MerkleRoot(nil),
	}}
	genesisIndex := core.HistoricalHeaderHash(genesis.Header, true, false)
	if genesisIndex == genesis.Hash() {
		t.Fatal("fixture does not distinguish historical and current hashes")
	}
	genesis.Header.Signature, err = private.Sign(genesisIndex)
	if err != nil {
		t.Fatal(err)
	}
	// Historical indexes can retain an older ID while the next header refers
	// to the authenticated parent's current encoding.
	child := core.Block{Header: core.BlockHeader{
		Height: 1, Timestamp: 2, PrevHash: genesis.Hash(), ValidatorPub: public,
		MerkleRoot: core.MerkleRoot(nil),
	}}
	if err := child.Header.Sign(private); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(t.TempDir(), "chain.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer deferCloseStartupTestResource(t, "database", db)
	for _, item := range []struct {
		block core.Block
		index crypto.Hash32
	}{{genesis, genesisIndex}, {child, child.Hash()}} {
		raw, err := json.Marshal(item.block)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.PutRawBlock(item.index, item.block.Header.Height, raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.PutTip(child.Hash(), 1); err != nil {
		t.Fatal(err)
	}
	if err := preflightStartupIndexSource(db, 1, child.Hash(), genesis.Hash(), genesisIndex,
		func(_ crypto.ValidatorPubKey, _ uint64) crypto.ValidatorPubKey { return public }); err != nil {
		t.Fatalf("authenticated historical source rejected: %v", err)
	}
	if err := preflightStartupIndexSource(db, 1, child.Hash(), genesis.Hash(), genesisIndex,
		func(_ crypto.ValidatorPubKey, _ uint64) crypto.ValidatorPubKey { return wrongAuthority }); err == nil {
		t.Fatal("historical hash accepted with the wrong authority")
	}
}
