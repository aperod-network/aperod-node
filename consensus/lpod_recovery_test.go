package consensus

import (
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/internal/testutil"
	"github.com/aperod/aperod/store"
)

func prepareLPoDRecoveryBlock(t *testing.T, e *Engine, priv crypto.ValidatorPrivKey, operations ...core.Transaction) *core.Block {
	t.Helper()
	parent := e.chain.Tip()
	b := &core.Block{Header: core.BlockHeader{
		Height: parent.Header.Height + 1, Round: parent.Header.Round + 1,
		PrevHash: parent.Hash(), Timestamp: parent.Header.Timestamp + 3_000_000_000,
		ValidatorPub: priv.Public(), BaseFee: nextBaseFee(parent.Header.BaseFee, parent.Size()),
		OraclePrice: 100_000_000,
	}, Txs: operations}
	r, checkpoint, payments, err := e.prepareLPoD(b, crypto.Address(e.cfg.RewardAddress))
	if err != nil {
		t.Fatal(err)
	}
	payout, err := e.cfg.Store.PayoutLPoD(b.Header.Height, r, checkpoint, payments)
	if err != nil {
		t.Fatal(err)
	}
	b.Txs = append([]core.Transaction{payout, core.LPoDCheckpointTx(checkpoint.Digest())}, operations...)
	b.Header.MerkleRoot = core.MerkleRoot(b.Txs)
	if err := b.Header.Sign(priv); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLPoDRecoveryNativeLifecycle(t *testing.T) {
	e, db, deposit, action, owner, priv, path := positionEngine(t)
	e.cfg.LPoDBeneficiaryActivationHeight = 4
	e.cfg.LPoDRecoveryActivationHeight = 4
	e.cfg.LPoDBeneficiaryNetwork = "mainnet"
	e.cfg.SecurityHardeningActivationHeight = 4
	e.SetTxVerifier(e.txVerifier, e.utxos)
	recipient := action.Beneficiary
	action.Beneficiary = crypto.EncodeAddress(crypto.MainnetByte, action.Owner, crypto.Point32{1})
	raw, err := json.Marshal(action)
	if err != nil {
		t.Fatal(err)
	}
	deposit.Extra = raw
	deposit.Signatures[0], err = crypto.MLSAGSignV4(action.Message(), core.LPoDOwnershipRing(action.Owner),
		0, owner.Spend.Private, crypto.BlindFactor(owner.Spend.Private), 0)
	if err != nil {
		t.Fatal(err)
	}
	source, err := crypto.AddScalars(owner.Spend.Private, crypto.ScalarFromUint64(1))
	if err != nil {
		t.Fatal(err)
	}
	deposit.Signatures[1], err = crypto.MLSAGSignV4(action.Message(), core.LPoDOwnershipRing(action.SourcePub),
		0, source, action.Blind, action.Amount)
	if err != nil {
		t.Fatal(err)
	}
	deposit.Inputs[0].KeyImage = deposit.Signatures[1].KeyImage
	for _, operations := range [][]core.Transaction{{*deposit}, nil} {
		b := prepareLPoDRecoveryBlock(t, e, priv, operations...)
		if err := e.handleIncomingBlock(b); err != nil {
			t.Fatal(err)
		}
	}
	parent := e.chain.Tip()
	before, err := db.LoadLPoDCheckpoint()
	if err != nil {
		t.Fatal(err)
	}
	id := hex.EncodeToString(action.PositionID[:])
	if before.PrincipalLocked != action.Amount || e.utxos.Get(action.SourceTx, action.SourceIndex) != nil {
		t.Fatal("the fixture did not lock issued collateral")
	}
	var earlierPayment bool
	for _, out := range parent.Txs[0].Outputs {
		key, err := crypto.ScanForOutput(crypto.Scalar32{}, action.Owner, out.TxPubKey, out.OneTimePub)
		if err == nil && key != nil {
			earlierPayment = true
		}
	}
	if !earlierPayment {
		t.Fatal("the legacy position has no prior canonical payment")
	}
	action.Action, action.Nonce = core.LPoDWithdraw, 1
	// These mutations are signed by the genuine owner. Signature rejection
	// cannot stand in for the authoritative position/nonce/amount checks.
	for _, mutate := range []func(*core.LPoDPositionAction){
		func(a *core.LPoDPositionAction) { a.Amount++ },
		func(a *core.LPoDPositionAction) { a.Nonce++ },
		func(a *core.LPoDPositionAction) { a.Vault[0] ^= 1 },
	} {
		forged := action
		mutate(&forged)
		tx, err := core.BuildLPoDRecoveryTx(forged, recipient, owner.Spend.Private)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.txVerifier.VerifyTxAtHeight(tx, 4); err != nil {
			t.Fatalf("negative control lacked a valid owner proof: %v", err)
		}
		probe := &core.Block{Header: core.BlockHeader{Height: 4, PrevHash: parent.Hash(),
			Timestamp: parent.Header.Timestamp + 3_000_000_000}, Txs: []core.Transaction{*tx}}
		if _, _, _, err := e.prepareLPoD(probe, crypto.Address(e.cfg.RewardAddress)); err == nil {
			t.Fatal("canonical position mismatch accepted")
		}
		unchanged, err := db.LoadLPoDCheckpoint()
		if err != nil {
			t.Fatal(err)
		}
		want, _ := json.Marshal(before)
		got, _ := json.Marshal(unchanged)
		if string(want) != string(got) || e.chain.Tip().Hash() != parent.Hash() {
			t.Fatal("rejected owner-authorized mismatch changed canonical funds")
		}
	}
	recovery, err := core.BuildLPoDRecoveryTx(action, recipient, owner.Spend.Private)
	if err != nil {
		t.Fatal(err)
	}
	block := prepareLPoDRecoveryBlock(t, e, priv, *recovery)
	if err := e.handleIncomingBlock(block); err != nil {
		t.Fatal(err)
	}
	after, err := db.LoadLPoDCheckpoint()
	if err != nil || after.PrincipalLocked != 0 || after.PrincipalReturned != action.Amount ||
		!after.Positions[id].Returned || after.Positions[id].RecoveryBeneficiary != recipient {
		t.Fatalf("principal or recovery destination changed: %v", err)
	}
	original := before.Positions[id].Deposit
	a, _ := json.Marshal(original)
	b, _ := json.Marshal(after.Positions[id].Deposit)
	if string(a) != string(b) {
		t.Fatal("recovery rewrote the original signed deposit")
	}
	assertOutput := func(d *store.DB) {
		t.Helper()
		rows, _, err := d.LPoDWalletOutputs(recipient, "", 100)
		if err != nil {
			t.Fatal(err)
		}
		var discovered bool
		for _, row := range rows {
			if row.TxHash != block.Txs[0].Hash() {
				continue
			}
			key, err := crypto.ScanForOutput(owner.View.Private, action.Owner, row.TxPubKey, row.OneTimePub)
			if err == nil && key != nil {
				discovered = true
			}
		}
		if !discovered {
			t.Fatal("recovered output missing from the original owner's discovery index")
		}
	}
	assertOutput(db)
	// Roll back the actual persisted checkpoint and UTXOs, then replay once.
	if err := e.utxos.RollbackBlock(block); err != nil {
		t.Fatal(err)
	}
	if err := e.chain.RollbackLastBlock(block); err != nil {
		t.Fatal(err)
	}
	if err := db.PutTip(parent.Hash(), parent.Header.Height); err != nil {
		t.Fatal(err)
	}
	rolled, err := db.LoadLPoDCheckpoint()
	if err != nil {
		t.Fatal(err)
	}
	a, _ = json.Marshal(before)
	b, _ = json.Marshal(rolled)
	if string(a) != string(b) {
		t.Fatal("rollback did not restore principal, nonce and recipient")
	}
	if err := e.handleIncomingBlock(block); err != nil {
		t.Fatal(err)
	}
	next := &core.Block{Header: core.BlockHeader{Height: block.Header.Height + 1,
		PrevHash: block.Hash(), Timestamp: block.Header.Timestamp + 3_000_000_000}, Txs: []core.Transaction{*recovery}}
	if _, _, _, err := e.prepareLPoD(next, crypto.Address(e.cfg.RewardAddress)); err == nil {
		t.Fatal("a closed recovery was payable twice")
	}
	// Close/reopen the actual store, rather than copying its in-memory state.
	testutil.Close(t, db)
	reopened, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer testutil.CleanupClose(t, reopened)
	persisted, err := reopened.LoadLPoDCheckpoint()
	if err != nil {
		t.Fatal(err)
	}
	a, _ = json.Marshal(after)
	b, _ = json.Marshal(persisted)
	if string(a) != string(b) {
		t.Fatal("reopening changed canonical recovery accounting")
	}
	assertOutput(reopened)
}
