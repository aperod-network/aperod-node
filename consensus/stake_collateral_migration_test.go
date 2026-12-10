package consensus

import (
	"log/slog"
	"testing"

	"github.com/aperod/aperod/core"
)

func TestStakeCollateralMigrationActivationWithoutWitnessHaltsEngine(t *testing.T) {
	engine := NewEngine(Config{
		StakeCollateralMigrationV1ActivationHeight: 100,
	}, core.NewChain(), core.NewMempool(core.DefaultMempoolConfig()), slog.Default())
	if engine.StartupError() == nil {
		t.Fatal("engine accepted stake migration activation without its registry and LPoD witness")
	}
	if !engine.halted.Load() {
		t.Fatal("engine did not halt for incomplete stake migration configuration")
	}
}
