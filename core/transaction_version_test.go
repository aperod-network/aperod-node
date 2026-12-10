package core_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

func TestRingCTV4ActivationBoundary(t *testing.T) {
	const activation = uint64(100)
	v4 := core.Transaction{
		Version: core.TxVersionCommitmentBinding,
		Inputs:  []core.RingInput{{}},
	}
	legacy := core.Transaction{
		Version: core.TxVersionBase,
		Inputs:  []core.RingInput{{}},
	}

	if err := core.ValidateTxVersionAtHeight(&v4, activation-1, activation); err == nil {
		t.Fatal("v4 accepted before activation height")
	}
	if err := core.ValidateTxVersionAtHeight(&v4, activation, activation); err != nil {
		t.Fatalf("v4 rejected at activation height: %v", err)
	}
	if err := core.ValidateTxVersionAtHeight(&v4, 1, 0); err != nil {
		t.Fatalf("v4 rejected when immediate activation was configured: %v", err)
	}
	if err := core.ValidateTxVersionAtHeight(&legacy, activation-1, activation); err != nil {
		t.Fatalf("legacy transaction rejected before activation: %v", err)
	}
	if err := core.ValidateTxVersionAtHeight(&legacy, activation+1, activation); err == nil {
		t.Fatal("legacy RingCT transaction accepted after commitment-binding activation")
	}

	coinbase := core.Transaction{Version: core.TxVersionBase}
	if err := core.ValidateTxVersionAtHeight(&coinbase, activation+1, activation); err != nil {
		t.Fatalf("coinbase rejected after activation: %v", err)
	}

	stake := core.Transaction{Version: core.TxVersionStake}
	if err := core.ValidateTxVersionAtHeight(&stake, activation+1, activation); err != nil {
		t.Fatalf("stake transaction rejected after activation: %v", err)
	}
}

func TestRingCTAmountBindingActivationBoundary(t *testing.T) {
	const activation = uint64(200)
	legacy := &core.Transaction{Version: core.TxVersionCLSAG, Inputs: []core.RingInput{{}}}
	bound := &core.Transaction{Version: core.TxVersionAmountBinding, Inputs: []core.RingInput{{}}}
	avm := &core.Transaction{Version: core.TxVersionAVM, Inputs: []core.RingInput{{}}}
	boundAVM := &core.Transaction{Version: core.TxVersionAVMAmountBinding, Inputs: []core.RingInput{{}}}

	args := func(tx *core.Transaction, height uint64) error {
		return core.ValidateTxVersionAtHeight(tx, height, 1, 1, 100, activation)
	}
	if err := args(legacy, activation-1); err != nil {
		t.Fatalf("legacy CLSAG rejected before amount-binding activation: %v", err)
	}
	if err := args(bound, activation-1); err == nil {
		t.Fatal("amount-binding version accepted before activation")
	}
	if err := args(boundAVM, activation-1); err == nil {
		t.Fatal("amount-binding AVM version accepted before activation")
	}
	if err := args(legacy, activation); err == nil {
		t.Fatal("legacy CLSAG accepted at amount-binding activation")
	}
	if err := args(avm, activation); err == nil {
		t.Fatal("legacy AVM accepted at amount-binding activation")
	}
	if err := args(bound, activation); err != nil {
		t.Fatalf("amount-binding version rejected at activation: %v", err)
	}
	if err := args(boundAVM, activation); err != nil {
		t.Fatalf("amount-binding AVM version rejected at activation: %v", err)
	}
	if err := core.ValidateTxVersionAtHeight(bound, activation, 1, 0, 100, activation); err == nil {
		t.Fatal("amount-binding version accepted without an active CLSAG height")
	}
}

func TestSlashEvidenceChunkVersionRequiresUnconfiguredForkAndPriorProofRules(t *testing.T) {
	const (
		clsagActivation         = uint64(10)
		amountBindingActivation = uint64(20)
		slashEvidenceActivation = uint64(30)
	)
	chunk := &core.Transaction{
		Version: core.TxVersionSlashEvidenceChunk,
		Inputs:  []core.RingInput{{}},
	}

	if err := core.ValidateTxVersionAtHeight(
		chunk, slashEvidenceActivation, 1,
		clsagActivation, clsagActivation, amountBindingActivation,
	); err == nil {
		t.Fatal("slash-evidence chunk accepted without an explicit activation")
	}
	if err := core.ValidateTxVersionAtHeight(
		chunk, slashEvidenceActivation-1, 1,
		clsagActivation, clsagActivation, amountBindingActivation, slashEvidenceActivation,
	); err == nil {
		t.Fatal("slash-evidence chunk accepted before its activation height")
	}
	if err := core.ValidateTxVersionAtHeight(
		chunk, slashEvidenceActivation, 1,
		clsagActivation, clsagActivation, amountBindingActivation, amountBindingActivation-1,
	); err == nil {
		t.Fatal("slash-evidence activation accepted before amount binding")
	}
	if err := core.ValidateTxVersionAtHeight(
		chunk, slashEvidenceActivation, 1,
		clsagActivation, clsagActivation, amountBindingActivation, slashEvidenceActivation,
	); err != nil {
		t.Fatalf("properly gated slash-evidence version rejected: %v", err)
	}
}

func TestSlashEvidenceChunkTransactionRejectsMalformedExtra(t *testing.T) {
	tx := core.Transaction{
		Version: core.TxVersionSlashEvidenceChunk,
		Extra:   []byte("not-a-branch-chunk"),
		Inputs:  []core.RingInput{{}},
		Outputs: []core.Output{{}},
	}
	if err := tx.Validate(); err == nil || !strings.Contains(err.Error(), "slash evidence chunk transaction") {
		t.Fatal("malformed slash-evidence transaction payload was accepted")
	}
}

func TestSlashEvidenceChunkTransactionUsesBoundedChunkPayload(t *testing.T) {
	var evidenceID crypto.Hash32
	evidenceID[0] = 9
	block := core.Block{
		Header: core.BlockHeader{
			Height:     9,
			Timestamp:  1_700_000_009,
			MerkleRoot: crypto.HashStr("transaction carrier test"),
		},
		Txs: []core.Transaction{{Extra: bytes.Repeat([]byte{0x33}, core.MaxSlashBranchChunkBytes+1)}},
	}
	chunks, err := core.SplitSlashBranchBody(evidenceID, block)
	if err != nil {
		t.Fatal(err)
	}
	extra, err := chunks[0].MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	tx := core.Transaction{
		Version: core.TxVersionSlashEvidenceChunk,
		Extra:   extra,
		Inputs:  []core.RingInput{{}},
		Outputs: []core.Output{{}},
	}
	if err := tx.Validate(); err == nil || !strings.Contains(err.Error(), "amount-bound output") {
		t.Fatalf("well-formed chunk did not reach standard amount-binding checks: %v", err)
	}
}

func TestSlashEvidenceChunkTransactionIsNotAdmittedToCurrentMempool(t *testing.T) {
	pool := core.NewMempool(core.DefaultMempoolConfig())
	tx := core.Transaction{
		Version: core.TxVersionSlashEvidenceChunk,
		Inputs:  []core.RingInput{{}},
	}
	if err := pool.Add(tx); err == nil {
		t.Fatal("slash-evidence chunk entered a mempool without consensus retention")
	}
	if pool.Count() != 0 {
		t.Fatal("rejected slash-evidence chunk changed the mempool")
	}
}

func TestStakeTransactionCannotCreateOutputs(t *testing.T) {
	extra := make([]byte, core.StakePayloadSize)
	extra[0] = byte(core.StakeWithdraw)

	withOutput := core.Transaction{
		Version: core.TxVersionStake,
		Extra:   extra,
		Outputs: []core.Output{{}},
	}
	if err := withOutput.Validate(); err == nil {
		t.Fatal("stake transaction with an output was accepted")
	}

	withoutOutput := core.Transaction{
		Version: core.TxVersionStake,
		Extra:   extra,
	}
	if err := core.NewTxVerifier(core.NewUTXOSet()).VerifyTx(&withoutOutput); err != nil {
		t.Fatalf("structurally valid zero-output stake transaction was rejected: %v", err)
	}
}

func TestMinFeeAtSaturatesOnOverflow(t *testing.T) {
	tx := core.Transaction{
		Inputs:  []core.RingInput{{}},
		Outputs: []core.Output{{}},
	}
	if got := tx.MinFeeAt(^uint64(0)); got != ^uint64(0) {
		t.Fatalf("overflowing minimum fee wrapped to %d", got)
	}
}
