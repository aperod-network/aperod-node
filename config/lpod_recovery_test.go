package config

import "testing"

func TestLPoDRecoveryHasIndependentPinnedSchedule(t *testing.T) {
	c := &Config{Network: Testnet}
	c.Consensus.LPoDBeneficiaryActivationHeight = 100
	if c.LPoDRecoveryValidationHeight() != 0 {
		t.Fatal("an existing beneficiary policy enabled a new wire format")
	}
	c.Consensus.LPoDRecoveryActivationHeight = 200
	if c.LPoDRecoveryValidationHeight() != 200 || c.LPoDBeneficiaryValidationHeight() != 100 {
		t.Fatal("the independent development schedules were conflated")
	}
	c.Network = Mainnet
	if c.LPoDRecoveryValidationHeight() != MainnetLPoDRecoveryActivationHeight ||
		c.LPoDBeneficiaryValidationHeight() != MainnetLPoDBeneficiaryActivationHeight {
		t.Fatal("a local override changed the Mainnet protocol schedule")
	}
	if MainnetLPoDRecoveryActivationHeight != 0 {
		t.Fatal("recovery was enabled without a coordinated release")
	}
}
