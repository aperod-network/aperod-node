package core_test

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"testing"

	"github.com/syndtr/goleveldb/leveldb"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/store"
)

func closeKeyImageTestDB(t *testing.T, db *store.DB) {
	t.Helper()
	if err := db.Close(); err != nil && !errors.Is(err, leveldb.ErrClosed) {
		t.Errorf("close native test database: %v", err)
	}
}

func sortedKeyImageTestSnapshot(set *core.UTXOSet) core.UTXOSnapshot {
	snapshot := set.TakeSnapshot()
	// Map iteration order is not part of the UTXO state.
	for _, records := range [][]*core.UTXO{snapshot.ActiveUTXOs, snapshot.StakedUTXOs, snapshot.SpentDecoys} {
		sort.Slice(records, func(i, j int) bool {
			if c := bytes.Compare(records[i].TxHash[:], records[j].TxHash[:]); c != 0 {
				return c < 0
			}
			return records[i].OutputIndex < records[j].OutputIndex
		})
	}
	return snapshot
}

func TestSignedTransfersRejectClosedKeyImageIndexAndRecover(t *testing.T) {
	for _, version := range []core.TxVersion{core.TxVersionCommitmentBinding, core.TxVersionCLSAG} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			alice, err := crypto.GenerateWalletKeys()
			if err != nil {
				t.Fatal(err)
			}
			bob, err := crypto.GenerateWalletKeys()
			if err != nil {
				t.Fatal(err)
			}
			chain, _, blind := makeGenesisWithCoinbase(t, alice, 10_000_000)
			owned := core.NewWalletScanner(alice.View.Private, alice.Spend.Public, alice.View.Public, crypto.MainnetByte).
				ScanChain(chain, 0, chain.Height())
			if len(owned) != 1 {
				t.Fatalf("funded output count = %d", len(owned))
			}
			owned[0].Blind = blind
			path := filepath.Join(t.TempDir(), "chain.db")
			db, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { closeKeyImageTestDB(t, db) })
			set := core.NewUTXOSetWithDB(db)
			set.Add(&owned[0].UTXO)
			decoys := make([]core.DecoyUTXO, crypto.RingSize-1)
			for i := range decoys {
				keys, err := crypto.GenerateWalletKeys()
				if err != nil {
					t.Fatal(err)
				}
				commit, err := crypto.Commit(uint64(i+1), crypto.BlindFactor{})
				if err != nil {
					t.Fatal(err)
				}
				decoys[i] = core.DecoyUTXO{OneTimePub: keys.Spend.Public, AmountCommit: commit}
				set.Add(&core.UTXO{TxHash: crypto.HashBytes([]byte{byte(i + 1)}),
					OneTimePub: keys.Spend.Public, AmountCommit: commit})
			}
			from, to := crypto.AddressFromKeys(crypto.TestnetByte, alice), crypto.AddressFromKeys(crypto.TestnetByte, bob)
			result, err := core.NewTxBuilder(alice.Spend.Private, alice.View.Private, alice.Spend.Public, owned, 1).
				WithVersion(version).WithDecoys(decoys).Build(1_000_000, to, from)
			if err != nil {
				t.Fatal(err)
			}
			tx := result.Tx
			if err := core.NewTxVerifier(set).VerifyTx(&tx); err != nil {
				t.Fatalf("funded signed control rejected: %v", err)
			}
			before := sortedKeyImageTestSnapshot(set)
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			if err := core.NewTxVerifier(set).VerifyTx(&tx); !errors.Is(err, leveldb.ErrClosed) {
				t.Fatalf("verifier did not preserve native storage error: %v", err)
			}
			block := &core.Block{Header: core.BlockHeader{Height: 1}, Txs: []core.Transaction{tx}}
			if err := set.ApplyBlock(block); !errors.Is(err, leveldb.ErrClosed) {
				t.Fatalf("apply did not preserve native storage error: %v", err)
			}
			if !reflect.DeepEqual(before, sortedKeyImageTestSnapshot(set)) {
				t.Fatal("failed transaction changed UTXO state")
			}
			reopened, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { closeKeyImageTestDB(t, reopened) })
			recovered := core.NewUTXOSetWithDB(reopened)
			recovered.RestoreFromSnapshot(before)
			if err := core.NewTxVerifier(recovered).VerifyTx(&tx); err != nil {
				t.Fatalf("same signed control failed after native reopen: %v", err)
			}
			if err := recovered.ApplyBlock(block); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSignedStakeRejectsClosedKeyImageIndexAndRecovers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "chain.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeKeyImageTestDB(t, db) })
	set := core.NewUTXOSetWithDB(db)
	tx, image, _ := makeStakeKeyImageV4TestTx(t, set)
	registry := core.NewValidatorRegistry()
	registry.SetUTXOSet(set)
	if err := registry.ConfigureStakeKeyImageV4(10); err != nil {
		t.Fatal(err)
	}
	if err := registry.ValidateBlockStakeTxs([]core.Transaction{tx}, 10); err != nil {
		t.Fatalf("signed funded stake control failed: %v", err)
	}
	before := set.TakeSnapshot()
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := registry.ValidateBlockStakeTxs([]core.Transaction{tx}, 10); !errors.Is(err, leveldb.ErrClosed) {
		t.Fatalf("stake registry hid storage failure: %v", err)
	}
	block := &core.Block{Header: core.BlockHeader{Height: 10}, Txs: []core.Transaction{tx}}
	if err := set.ApplyBlock(block); !errors.Is(err, leveldb.ErrClosed) {
		t.Fatalf("stake preflight hid storage failure: %v", err)
	}
	if !reflect.DeepEqual(before, set.TakeSnapshot()) {
		t.Fatal("failed stake preflight changed collateral")
	}
	reopened, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeKeyImageTestDB(t, reopened) })
	recovered := core.NewUTXOSetWithDB(reopened)
	recovered.RestoreFromSnapshot(before)
	registry.SetUTXOSet(recovered)
	if err := registry.ValidateBlockStakeTxs([]core.Transaction{tx}, 10); err != nil {
		t.Fatal(err)
	}
	if err := recovered.ApplyBlock(block); err != nil {
		t.Fatal(err)
	}
	if spent, err := recovered.HasSpentKeyImage(image); !spent || err != nil {
		t.Fatalf("recovered stake did not reserve key image: %v %v", spent, err)
	}
}
