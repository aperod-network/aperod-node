package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/aperod/aperod/config"
)

func TestSlashSettlementV2StartupRequiresFullStateReplayVerifier(t *testing.T) {
	if err := refuseSlashSettlementV2ActivationUntilFullReplayIsWired(0); err != nil {
		t.Fatalf("disabled feature should not require a verifier: %v", err)
	}
	if err := refuseSlashSettlementV2ActivationUntilFullReplayIsWired(6_542_500); err == nil {
		t.Fatal("activation with only header-level verification was accepted")
	}
}

func TestValidateConfigRefusesSlashV2BeforeReportingSuccess(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.DataDir = filepath.Join(t.TempDir(), "must-not-be-created")
	cfg.P2P.AllowedPeers = []string{strings.Repeat("a", 64)}
	cfg.Consensus.LPoDMigrationFile = "migration.yaml"
	cfg.Consensus.StakeCollateralMigrationV1ActivationHeight = 100
	cfg.Consensus.StakeSlashSettlementV2ActivationHeight = 6_542_500
	raw, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "node.yaml")
	if err := os.WriteFile(configPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	oldArgs := os.Args
	os.Args = []string{"aperod-node", "--config", configPath, "--validate-config"}
	t.Cleanup(func() { os.Args = oldArgs })

	err = run()
	if err == nil || !strings.Contains(err.Error(), "full-state replay pipeline is not wired and verified") {
		t.Fatalf("config validation should refuse V2 activation, got %v", err)
	}
	if _, statErr := os.Stat(cfg.DataDir); !os.IsNotExist(statErr) {
		t.Fatalf("config-only refusal created node data: %v", statErr)
	}
}
