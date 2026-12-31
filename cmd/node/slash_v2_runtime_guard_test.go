package main

import "testing"

func TestSlashSettlementV2StartupRequiresFullStateReplayVerifier(t *testing.T) {
	if err := refuseSlashSettlementV2ActivationUntilFullReplayIsWired(0); err != nil {
		t.Fatalf("disabled feature should not require a verifier: %v", err)
	}
	if err := refuseSlashSettlementV2ActivationUntilFullReplayIsWired(6_542_500); err == nil {
		t.Fatal("activation with only header-level verification was accepted")
	}
}
