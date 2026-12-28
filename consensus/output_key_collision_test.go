package consensus

import (
	"io"
	"log/slog"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

func TestEvictOutputKeyCollisionsDropsOnlyCopiedProtocolKeys(t *testing.T) {
	e := &Engine{
		pool: core.NewMempool(core.DefaultMempoolConfig()),
		log:  slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	withKey := func(key byte) core.Transaction {
		return core.Transaction{Outputs: []core.Output{{OneTimePub: crypto.Point32{key}}}}
	}
	payout := withKey(1)
	kept, evicted := e.evictOutputKeyCollisions(payout, []core.Transaction{withKey(2), withKey(1), withKey(3)})
	if evicted != 1 || len(kept) != 2 {
		t.Fatalf("evicted=%d kept=%d, want 1 and 2", evicted, len(kept))
	}
	for _, tx := range kept {
		if tx.Outputs[0].OneTimePub == payout.Outputs[0].OneTimePub {
			t.Fatal("colliding transaction was kept")
		}
	}
	if _, evicted = e.evictOutputKeyCollisions(core.Transaction{}, kept); evicted != 0 {
		t.Fatalf("payout without outputs evicted %d transactions", evicted)
	}
}
