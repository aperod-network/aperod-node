package config

import (
	"strings"
	"testing"
)

func TestWitnessMainnetScheduleCannotBeChangedByOperator(t *testing.T) {
	c := DefaultConfig()
	c.Network = Mainnet
	if MainnetWitnessActivationHeight != 4_220_000 {
		t.Fatal("coordinated Mainnet boundary changed")
	}
	for _, relay := range []bool{false, true} {
		c.Consensus.NonValidator = relay
		c.Consensus.WitnessActivationHeight = 4_500_000
		if c.WitnessValidationHeight() != MainnetWitnessActivationHeight {
			t.Fatal("operator changed compiled Mainnet schedule")
		}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "mainnet witness_activation_height") {
			t.Fatalf("Mainnet override accepted: %v", err)
		}
	}
}

func TestWitnessMainnetZeroCannotDisableCompiledSchedule(t *testing.T) {
	for _, requested := range []uint64{0, MainnetWitnessActivationHeight} {
		got, err := ResolveWitnessActivationHeight(Mainnet, requested)
		if err != nil || got != 4_220_000 {
			t.Fatalf("Mainnet schedule %d resolved to %d: %v", requested, got, err)
		}
		c := DefaultConfig()
		c.Network = Mainnet
		c.Consensus.WitnessActivationHeight = requested
		if c.WitnessValidationHeight() != got {
			t.Fatal("configuration getter disagrees with validated schedule")
		}
	}
	for _, requested := range []uint64{1, MainnetWitnessActivationHeight - 1,
		MainnetWitnessActivationHeight + 1, 1 << 63, ^uint64(0)} {
		if _, err := ResolveWitnessActivationHeight(Mainnet, requested); err == nil {
			t.Fatalf("accepted unilateral Mainnet schedule %d", requested)
		}
	}
	for _, network := range []Network{Testnet, Network("devnet")} {
		for _, requested := range []uint64{0, 100, MainnetWitnessActivationHeight} {
			got, err := ResolveWitnessActivationHeight(network, requested)
			if err != nil || got != requested {
				t.Fatalf("development schedule changed: %s %d -> %d: %v", network, requested, got, err)
			}
		}
		if _, err := ResolveWitnessActivationHeight(network, 1<<63); err == nil {
			t.Fatal("accepted overflowing development schedule")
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
