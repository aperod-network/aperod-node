package config

import (
	"strings"
	"testing"
)

func TestStakeCollateralMigrationActivationRequiresCanonicalLPoDWitness(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Consensus.StakeCollateralMigrationV1ActivationHeight = 100
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "requires a canonical LPoD migration") {
		t.Fatalf("activation without canonical LPoD witness: got %v", err)
	}
}

func TestStakeSlashSettlementActivationRequiresMigrationOrdering(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Consensus.LPoDMigrationFile = "/tmp/fake-lpod.json"
	cfg.Consensus.StakeCollateralMigrationV1ActivationHeight = 4_500_000
	cfg.Consensus.StakeSlashSettlementV1ActivationHeight = 4_499_999
	if err := cfg.Validate(); err == nil {
		t.Fatal("slash settlement height earlier than collateral migration height was accepted")
	}
	cfg.Consensus.StakeSlashSettlementV1ActivationHeight = 4_530_000
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid ordered activation heights rejected: %v", err)
	}
}
