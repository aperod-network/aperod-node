package consensus

import (
	"strings"
	"testing"

	"github.com/aperod/aperod/core"
)

// Slash evidence body chunks are not a monetary settlement. Keep them out of
// consensus until a coordinated activation wires in complete proof validation,
// collateral debit, owner recovery, burn accounting, replay protection, and
// rollback as one transition.
func TestSlashEvidenceChunkDoesNotEnterConsensusWithoutSettlementActivation(t *testing.T) {
	engine := &Engine{cfg: Config{
		RingCTCLSAGActivationHeight:         10,
		RingCTAmountBindingActivationHeight: 20,
	}}
	tx := &core.Transaction{
		Version: core.TxVersionSlashEvidenceChunk,
		Inputs:  []core.RingInput{{}},
	}

	err := engine.validateVersionWithSales(tx, 100, 5)
	if err == nil || !strings.Contains(err.Error(), "is not active") {
		t.Fatalf("slash evidence chunk error = %v, want inactive consensus version", err)
	}
}
