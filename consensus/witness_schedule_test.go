package consensus

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/internal/testutil"
	"github.com/aperod/aperod/store"
)

func TestWitnessScheduleReachesEngineBlockVerifier(t *testing.T) {
	utxos := core.NewUTXOSet()
	v := core.NewTxVerifier(utxos)
	e := &Engine{cfg: Config{WitnessActivationHeight: 100}}
	e.SetTxVerifier(v, utxos)
	b := &core.Block{Header: core.BlockHeader{Height: 100}}
	if err := v.VerifyBlock(b); err == nil || !strings.Contains(err.Error(), "witness header version") {
		t.Fatalf("engine did not propagate witness schedule: %v", err)
	}
	b.Header.Version, b.Header.WitnessRoot = core.WitnessHeaderVersion, core.WitnessRootV1(nil)
	if err := v.VerifyBlock(b); err != nil {
		t.Fatalf("correct versioned block rejected: %v", err)
	}
	b.Header.WitnessRoot[0] ^= 1
	if err := e.validateSelfProducedBlock(b); err == nil || !strings.Contains(err.Error(), "witness root mismatch") {
		t.Fatalf("producer bypassed witness gate: %v", err)
	}
	if err := e.handleIncomingBlock(b); err == nil || !strings.Contains(err.Error(), "witness root mismatch") {
		t.Fatalf("incoming block bypassed witness gate: %v", err)
	}
}

func TestWitnessProducerCommitsFinalLPoDPayoutAndPersists(t *testing.T) {
	e, db, _, _, _, _, dir := positionEngine(t)
	e.cfg.WitnessActivationHeight = 2
	e.SetTxVerifier(e.txVerifier, e.utxos)
	b, err := e.produceBlock(2, 2, e.chain.Tip())
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Txs) < 2 || !b.Txs[0].IsLPoDPayout() {
		t.Fatal("fixture did not exercise synthesized LPoD transactions")
	}
	if err := b.ValidateWitnessActivation(2); err != nil {
		t.Fatalf("producer did not commit to final transaction list: %v", err)
	}
	if !b.Header.VerifySignature() {
		t.Fatal("producer did not sign the witness commitment")
	}
	if err := e.handleIncomingBlock(b); err != nil {
		t.Fatalf("peer verification rejected produced witness block: %v", err)
	}
	testutil.Close(t, db)
	reopened, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer testutil.CleanupClose(t, reopened)
	raw, err := reopened.GetRawBlock(b.Hash())
	if err != nil {
		t.Fatal(err)
	}
	var decoded core.Block
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Hash() != b.Hash() {
		t.Fatal("reopened canonical block lost witness identity")
	}
	if err := decoded.ValidateWitnessActivation(2); err != nil {
		t.Fatalf("reopened canonical witness failed validation: %v", err)
	}
	if !decoded.Header.VerifySignature() {
		t.Fatal("reopened canonical witness signature failed")
	}
	flattened, err := reopened.GetBlock(b.Hash())
	if err != nil {
		t.Fatal(err)
	}
	if flattened.Hash != b.Hash() || flattened.TxCount != len(b.Txs) {
		t.Fatal("canonical-to-flattened API decode lost versioned block identity")
	}
}
