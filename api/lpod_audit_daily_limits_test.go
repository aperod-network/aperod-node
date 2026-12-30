package api

import "testing"

func TestDailyAuditBlockLimitRemainsOneHundredThousand(t *testing.T) {
	if lpodDailyMaxBlocks != 100_000 {
		t.Fatalf("daily audit block limit = %d, want 100000", lpodDailyMaxBlocks)
	}
}
