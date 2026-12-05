package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

// Optional cross-runtime check. Both inputs are generated from a public test
// phrase, and no network, persistent chain, real key or real funds are used.
func TestWASMAmountBindingSignedFixture(t *testing.T) {
	fixturePath, signedPath := os.Getenv("WASM_TRANSFER_FIXTURE"), os.Getenv("WASM_SIGNED_FIXTURE")
	if fixturePath == "" || signedPath == "" {
		t.Skip("offline cross-runtime fixture not requested")
	}
	type output struct {
		OneTimePub   string `json:"one_time_pub"`
		AmountCommit string `json:"amount_commit"`
	}
	var fixture struct {
		Output output   `json:"output"`
		Decoys []output `json:"decoys"`
	}
	data, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(signedPath)
	if err != nil {
		t.Fatal(err)
	}
	var signed struct {
		Tx core.Transaction `json:"tx"`
	}
	if err := json.Unmarshal(data, &signed); err != nil {
		t.Fatal(err)
	}
	if signed.Tx.Version != core.TxVersionAmountBinding {
		t.Fatalf("WASM produced transaction version %d, want 13", signed.Tx.Version)
	}
	set := core.NewUTXOSet()
	for i, row := range append([]output{fixture.Output}, fixture.Decoys...) {
		pub, err := hex.DecodeString(row.OneTimePub)
		if err != nil || len(pub) != 32 {
			t.Fatal("invalid public fixture key")
		}
		commit, err := hex.DecodeString(row.AmountCommit)
		if err != nil || len(commit) != 32 {
			t.Fatal("invalid public fixture commitment")
		}
		u := &core.UTXO{TxHash: crypto.HashStr("offline-wasm-fixture-" + strconv.Itoa(i))}
		copy(u.OneTimePub[:], pub)
		copy(u.AmountCommit[:], commit)
		set.Add(u)
	}
	verifier := core.NewTxVerifier(set)
	if err := verifier.VerifyTx(&signed.Tx); err != nil {
		t.Fatalf("actual WASM signature failed canonical cryptographic verification: %v", err)
	}
	clone := func() core.Transaction {
		var result struct {
			Tx core.Transaction `json:"tx"`
		}
		if err := json.Unmarshal(data, &result); err != nil {
			t.Fatal(err)
		}
		return result.Tx
	}
	badFee := clone()
	badFee.Fee++
	if err := verifier.VerifyTx(&badFee); err == nil {
		t.Fatal("modified fee accepted")
	}
	badAmount := clone()
	badAmount.Outputs[0].EncAmount[0] ^= 1
	if err := verifier.VerifyTx(&badAmount); err == nil {
		t.Fatal("modified confidential amount accepted")
	}
	for _, input := range signed.Tx.Inputs {
		set.MarkSpent(input.KeyImage)
	}
	if err := verifier.VerifyTx(&signed.Tx); err == nil {
		t.Fatal("double spend accepted")
	}
}
