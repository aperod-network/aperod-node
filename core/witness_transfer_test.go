package core_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

func TestWitnessBindsAlternativeValidTransferProof(t *testing.T) {
	alice, err := crypto.GenerateWalletKeys()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := crypto.GenerateWalletKeys()
	if err != nil {
		t.Fatal(err)
	}
	chain, _, blind := makeGenesisWithCoinbase(t, alice, 50_000_000)
	scanner := core.NewWalletScanner(alice.View.Private, alice.Spend.Public, alice.View.Public, crypto.TestnetByte)
	owned := scanner.ScanChain(chain, 0, chain.Height())
	if len(owned) != 1 {
		t.Fatal("missing actual owned funding")
	}
	owned[0].Blind = blind
	set := core.NewUTXOSet()
	set.Add(&owned[0].UTXO)
	decoys := make([]core.DecoyUTXO, crypto.RingSize-1)
	for i := range decoys {
		keys, keyErr := crypto.GenerateWalletKeys()
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		c, commitErr := crypto.Commit(uint64(i+1), blind)
		if commitErr != nil {
			t.Fatal(commitErr)
		}
		decoys[i] = core.DecoyUTXO{OneTimePub: keys.Spend.Public, AmountCommit: c}
		set.Add(&core.UTXO{OneTimePub: keys.Spend.Public, AmountCommit: c})
	}
	result, err := core.NewTxBuilder(alice.Spend.Private, alice.View.Private, alice.Spend.Public, owned, 1).
		WithVersion(core.TxVersionCLSAG).WithDecoys(decoys).
		Build(1_000_000, crypto.AddressFromKeys(crypto.TestnetByte, bob), crypto.AddressFromKeys(crypto.TestnetByte, alice))
	if err != nil {
		t.Fatal(err)
	}
	v := core.NewTxVerifier(set)
	v.SetWitnessActivationHeight(100)
	priv, pub, err := crypto.GenerateValidatorKey()
	if err != nil {
		t.Fatal(err)
	}
	b := &core.Block{Header: core.BlockHeader{
		Height: 100, Version: core.WitnessHeaderVersion, Timestamp: 100, ValidatorPub: pub,
	}, Txs: []core.Transaction{result.Tx}}
	b.Header.MerkleRoot, b.Header.WitnessRoot = core.MerkleRoot(b.Txs), core.WitnessRootV1(b.Txs)
	if err := b.Header.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if err := b.Validate(); err != nil {
		t.Fatalf("signed valid control: %v", err)
	}
	if err := v.VerifyBlock(b); err != nil {
		t.Fatalf("funded valid control: %v", err)
	}
	originalHash, originalID := b.Hash(), result.Tx.Hash()
	// Produce another *valid* randomized proof of the very same commitment.
	// No transaction signing message or CLSAG signature needs changing.
	proof, err := crypto.ProveRange(1_000_000, result.PayBlind)
	if err != nil {
		t.Fatal(err)
	}
	b.Txs[0].RangeProofs = append([]*crypto.RangeProof(nil), b.Txs[0].RangeProofs...)
	b.Txs[0].RangeProofs[0] = proof
	if err := v.VerifyTx(&b.Txs[0]); err != nil {
		t.Fatalf("replacement must remain cryptographically valid: %v", err)
	}
	if b.Txs[0].Hash() != originalID || core.MerkleRoot(b.Txs) != b.Header.MerkleRoot {
		t.Fatal("test changed transaction identity instead of only its witness")
	}
	if !b.Header.VerifySignature() {
		t.Fatal("test incorrectly invalidated the original header signature")
	}
	if err := v.VerifyBlock(b); err == nil || !strings.Contains(err.Error(), "witness root mismatch") {
		t.Fatalf("valid witness replacement bypassed block commitment: %v", err)
	}
	// The authorized producer can commit to the new valid proof, but this
	// necessarily creates a different block ID and requires a new signature.
	b.Header.WitnessRoot = core.WitnessRootV1(b.Txs)
	if b.Header.VerifySignature() || b.Hash() == originalHash {
		t.Fatal("new witness did not require a new signed block identity")
	}
	if err := b.Header.Sign(priv); err != nil {
		t.Fatal(err)
	}
	if err := v.VerifyBlock(b); err != nil {
		t.Fatalf("recommitted valid replacement rejected: %v", err)
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	var decoded core.Block
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Hash() != b.Hash() {
		t.Fatal("wire round trip lost signed witness commitment")
	}
	if err := decoded.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := v.VerifyBlock(&decoded); err != nil {
		t.Fatal(err)
	}
	// Verification is read-only, including the failed replacement.
	if set.IsSpent(b.Txs[0].Inputs[0].KeyImage) {
		t.Fatal("verification consumed the funded control")
	}
	if err := v.VerifyTx(&result.Tx); err != nil {
		t.Fatalf("original funds no longer verifiable: %v", err)
	}
}
