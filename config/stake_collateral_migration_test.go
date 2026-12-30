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

func TestRetiredStakeSlashSettlementV1CannotBeConfigured(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Consensus.StakeSlashSettlementV1ActivationHeight = 100
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "stake_slash_settlement_v1 is retired") {
		t.Fatalf("legacy fixed-10%% settlement was not rejected: %v", err)
	}
}
