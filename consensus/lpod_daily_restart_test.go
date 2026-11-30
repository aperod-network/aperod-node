// SPDX-License-Identifier: Apache-2.0
// Copyright (c) web3 Aperod APRO team

package consensus

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/aperod/aperod/avm"
	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/store"
)

// Reconstruct volatile chain, UTXO and engine state from the closed database.
// This fixture has only genesis validators and no stake-registry mutations.
func reopenDailyPayoutEngine(t *testing.T, previous *Engine, path string) (*Engine, *store.DB) {
	t.Helper()
	height, hash := previous.chain.Tip().Header.Height, previous.chain.Tip().Hash()
	if err := previous.cfg.Store.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	chain, utxos := core.NewChain(), core.NewUTXOSet()
	for h := uint64(0); h <= height; h++ {
		raw, err := db.GetRawBlockByHeight(h)
		if err != nil {
			t.Fatal(err)
		}
		var block core.Block
		if err := json.Unmarshal(raw, &block); err != nil {
			t.Fatal(err)
		}
		if h == 0 {
			err = chain.SetGenesis(&block)
		} else {
			err = chain.AddBlock(&block)
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := utxos.ApplyBlock(&block); err != nil {
			t.Fatal(err)
		}
	}
	if chain.Tip().Hash() != hash {
		t.Fatal("restart did not restore the canonical tip")
	}
	cfg := previous.cfg
	cfg.Store = db
	cfg.Registry = core.NewValidatorRegistry()
	cfg.Registry.InitFromGenesis(cfg.Validators, core.MinStakeNAPR)
	cfg.OnCanonicalBlock = func(block *core.Block, prepared *avm.PreparedBlock) error {
		raw, err := json.Marshal(block)
		if err != nil {
			return err
		}
		return avm.CommitCanonicalBlock(db, block, raw, prepared)
	}
	engine := NewEngine(cfg, chain, core.NewMempool(core.DefaultMempoolConfig()), previous.log)
	engine.SetTxVerifier(core.NewTxVerifier(utxos), utxos)
	if err := engine.StartupError(); err != nil {
		t.Fatalf("restored daily engine is not ready: %v", err)
	}
	return engine, db
}

func TestLPoDDailyPayoutSurvivesPreSettlementRestartAndMissedBoundary(t *testing.T) {
	e, db, deposit, _, owner, priv, path := positionEngine(t)
	e.cfg.LPoDValidatorDailyUpgradeHeight = 3
	acceptPositionBlock(t, e, priv, int64(3*time.Second))
	baseline, err := db.LoadLPoDCheckpoint()
	if err != nil || baseline == nil {
		t.Fatalf("load legacy checkpoint: %v", err)
	}
	address := crypto.AddressFromKeys(crypto.MainnetByte, owner)
	e.cfg.RewardAddress = string(address)
	activation := acceptPositionBlock(t, e, priv, int64(3*time.Second), *deposit)
	boundary, err := store.LPoDNextDailyBoundaryAfter24h(activation.Header.Timestamp)
	if err != nil {
		t.Fatal(err)
	}
	acceptPositionBlockAt(t, e, priv, boundary-int64(time.Second))
	pending, err := db.LoadLPoDCheckpoint()
	if err != nil || pending == nil || pending.State.PendingLeader == 0 {
		t.Fatalf("no durable validator accrual before restart: checkpoint=%+v err=%v", pending, err)
	}
	if pending.State.LeaderPaid != baseline.State.LeaderPaid ||
		pending.State.AngelPaid != baseline.State.AngelPaid {
		t.Fatal("daily rewards were paid before the first boundary")
	}
	pendingDigest := pending.Digest()
	e, db = reopenDailyPayoutEngine(t, e, path)
	restored, err := db.LoadLPoDCheckpoint()
	if err != nil || restored == nil || restored.Digest() != pendingDigest {
		t.Fatalf("restart lost or changed pending daily rewards: %v", err)
	}
	if rows, _, err := db.LPoDWalletOutputs(address, "", 128); err != nil || len(rows) != 0 {
		t.Fatalf("unsettled accrual became a wallet credit: rows=%d err=%v", len(rows), err)
	}

	// No blocks were produced at 20:00 MSK. Settle once when production resumes,
	// rather than dropping the due payment or producing a payment per missed slot.
	first := acceptPositionBlockAt(t, e, priv, boundary+int64(6*time.Hour))
	firstState, err := db.LoadLPoDCheckpoint()
	if err != nil || firstState == nil || firstState.State.PendingLeader != 0 {
		t.Fatalf("late daily settlement failed: checkpoint=%+v err=%v", firstState, err)
	}
	if firstState.State.LeaderPaid <= baseline.State.LeaderPaid ||
		firstState.State.AngelPaid <= baseline.State.AngelPaid {
		t.Fatal("settlement must pay both validator and Guardian accrual")
	}
	nextBoundary := firstState.NextValidatorPayoutNS
	moscow := time.Unix(0, nextBoundary).In(time.FixedZone("MSK", 3*60*60))
	if nextBoundary <= first.Header.Timestamp || moscow.Hour() != 20 ||
		moscow.Minute() != 0 || moscow.Second() != 0 {
		t.Fatal("late settlement moved the next payout away from 20:00 MSK")
	}
	if firstState.PrincipalLocked != pending.PrincipalLocked ||
		firstState.PrincipalReturned != pending.PrincipalReturned {
		t.Fatal("daily rewards changed the deposited principal")
	}
	var totalOpened uint64
	checkCredit := func(block *core.Block, before, after *store.LPoDCheckpoint, count int) {
		t.Helper()
		rows, _, err := db.LPoDWalletOutputs(address, "", 128)
		if err != nil || len(rows) != count {
			t.Fatalf("daily wallet output count=%d, want %d: %v", len(rows), count, err)
		}
		want := after.State.LeaderPaid - before.State.LeaderPaid +
			after.State.AngelPaid - before.State.AngelPaid
		found := 0
		for _, row := range rows {
			if row.TxHash != block.Txs[0].Hash() {
				continue
			}
			found++
			shared, err := crypto.ScanForOutput(owner.View.Private, owner.Spend.Public, row.TxPubKey, row.OneTimePub)
			if err != nil || shared == nil || core.DecryptAmount(row.EncAmount, shared) != want {
				t.Fatalf("owner could not open the exact combined daily reward: %v", err)
			}
			blind, err := crypto.DeterministicPaymentBlind(*shared, want)
			if err != nil {
				t.Fatal(err)
			}
			commitment, err := crypto.Commit(want, blind)
			if err != nil || commitment != row.AmountCommit {
				t.Fatalf("daily reward opening does not match its commitment: %v", err)
			}
			output := e.utxos.Get(row.TxHash, row.OutputIndex)
			if output == nil || output.ProtocolLocked {
				t.Fatal("daily reward is not an available output")
			}
			totalOpened += want
		}
		if found != 1 {
			t.Fatalf("one owner must receive one output per day, got %d", found)
		}
	}
	checkCredit(first, baseline, firstState, 1)
	firstDigest := firstState.Digest()
	e, db = reopenDailyPayoutEngine(t, e, path)
	restored, err = db.LoadLPoDCheckpoint()
	if err != nil || restored == nil || restored.Digest() != firstDigest {
		t.Fatalf("post-settlement restart changed the paid checkpoint: %v", err)
	}
	acceptPositionBlock(t, e, priv, int64(3*time.Second))
	afterRestart, err := db.LoadLPoDCheckpoint()
	if err != nil || afterRestart == nil ||
		afterRestart.State.LeaderPaid != firstState.State.LeaderPaid ||
		afterRestart.State.AngelPaid != firstState.State.AngelPaid {
		t.Fatalf("restart paid the same daily reward twice: %v", err)
	}
	if rows, _, err := db.LPoDWalletOutputs(address, "", 128); err != nil || len(rows) != 1 {
		t.Fatalf("restart duplicated the wallet credit: rows=%d err=%v", len(rows), err)
	}
	second := acceptPositionBlockAt(t, e, priv, nextBoundary)
	secondState, err := db.LoadLPoDCheckpoint()
	if err != nil || secondState == nil {
		t.Fatalf("load second-day checkpoint: %v", err)
	}
	checkCredit(second, firstState, secondState, 2)
	wantTotal := secondState.State.LeaderPaid - baseline.State.LeaderPaid +
		secondState.State.AngelPaid - baseline.State.AngelPaid
	if totalOpened != wantTotal {
		t.Fatal("two daily wallet credits differ from the canonical paid totals")
	}
}
