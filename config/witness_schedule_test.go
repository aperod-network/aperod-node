package config

import (
	"strings"
	"testing"
)

func TestWitnessMainnetScheduleCannotBeEnabledByOperator(t *testing.T) {
	c := DefaultConfig()
	c.Network = Mainnet
	if MainnetWitnessActivationHeight != 0 {
		t.Fatal("candidate must not silently activate Mainnet")
	}
	for _, relay := range []bool{false, true} {
		c.Consensus.NonValidator = relay
		c.Consensus.WitnessActivationHeight = 4_500_000
		if c.WitnessValidationHeight() != 0 {
			t.Fatal("operator changed compiled Mainnet schedule")
		}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "mainnet witness_activation_height") {
			t.Fatalf("Mainnet override accepted: %v", err)
		}
	}
}

func TestWitnessDevelopmentScheduleAndRange(t *testing.T) {
	c := DefaultConfig()
	c.Consensus.NonValidator = true
	c.Consensus.WitnessActivationHeight = 100
	if c.WitnessValidationHeight() != 100 {
		t.Fatal("development schedule lost")
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	c.Consensus.WitnessActivationHeight = 1 << 63
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "witness_activation_height exceeds") {
		t.Fatalf("overflowing activation accepted: %v", err)
	}
}
