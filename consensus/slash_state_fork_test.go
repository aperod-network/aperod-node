package consensus

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/internal/testutil"
	"github.com/aperod/aperod/store"
)

func sessionRoot(t *testing.T, s interface{ StateRoot() (crypto.Hash32, error) }) crypto.Hash32 {
	t.Helper()
	root, err := s.StateRoot()
	testutil.NoError(t, err)
	return root
}

// A linked fork must commit to the same root as the full serialize and import
// path it replaces, and must stay independent of its parent.
func TestSlashReplayForkByLinkingKeepsRoot(t *testing.T) {
	e, _, deposit, _, _, priv, _ := positionEngine(t)
	acceptCandidate(t, e, priv, *deposit)
	_, dir, root := captureRoot(t, e)
	restorer := SlashStateRestorer{Rules: e.cfg, WorkDir: t.TempDir()}
	session, err := restorer.RestoreDir(dir)
	testutil.NoError(t, err)
	defer func() { testutil.NoError(t, session.Close()) }()

	imported, err := restorer.RestoreDir(dir)
	testutil.NoError(t, err)
	defer func() { testutil.NoError(t, imported.Close()) }()

	var forks []store.SlashReplayBranch
	for range 3 {
		fork, err := session.ForkAtTip()
		testutil.NoError(t, err)
		defer func() { testutil.NoError(t, fork.Close()) }()
		forks = append(forks, fork)
	}
	for _, fork := range forks {
		if got := sessionRoot(t, fork); got != root || got != sessionRoot(t, imported) {
			t.Fatal("linked fork changed the state root")
		}
	}

	next := acceptCandidate(t, e, priv)
	_, _, liveRoot := captureRoot(t, e)
	testutil.NoError(t, session.ApplyCanonicalBlock(*next))
	if sessionRoot(t, session) != liveRoot {
		t.Fatal("parent diverged after being forked")
	}
	if sessionRoot(t, forks[2]) != root {
		t.Fatal("parent replay reached into a fork")
	}
	advanced, err := session.ForkAtTip()
	testutil.NoError(t, err)
	defer func() { testutil.NoError(t, advanced.Close()) }()
	if sessionRoot(t, advanced) != liveRoot {
		t.Fatal("fork after replay changed the state root")
	}
}

func TestSlashReplayRunsOutsideBlockAcceptanceAndStops(t *testing.T) {
	e, _, _, _, _, priv, _ := positionEngine(t)
	_, dir, _ := captureRoot(t, e)
	worker, err := store.NewSlashReplayWorker(archiveRoot(t),
		store.SlashReplayLimits{MaxDuration: time.Minute, MaxDiskBytes: 1 << 30})
	testutil.NoError(t, err)
	restored, resume := make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rules := e.cfg
	next := buildPositionCandidate(t, e, priv, 3_000_000_000)
	done, err := worker.Start(ctx, func(work string, guard func() error) error {
		session, err := SlashStateRestorer{Rules: rules, WorkDir: work, Guard: guard}.RestoreDir(dir)
		if err != nil {
			return err
		}
		close(restored)
		<-resume
		return errors.Join(session.ApplyCanonicalBlock(next), session.Close())
	})
	testutil.NoError(t, err)
	select {
	case <-restored:
	case err := <-done:
		t.Fatalf("replay ended early: %v", err)
	}
	if _, err := worker.Start(ctx, func(string, func() error) error { return nil }); !errors.Is(err, store.ErrSlashReplayBusy) {
		t.Fatalf("second replay: %v", err)
	}
	// The replay is stalled; the live node keeps accepting blocks.
	testutil.NoError(t, e.handleIncomingBlock(&next))
	cancel()
	close(resume)
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled replay: %v", err)
	}
}

// Run with APEROD_SLASH_REPLAY_COST_UTXOS=1000000 to measure replay costs.
func TestSlashReplayCost(t *testing.T) {
	count, _ := strconv.Atoi(os.Getenv("APEROD_SLASH_REPLAY_COST_UTXOS"))
	if count <= 0 {
		t.Skip("set APEROD_SLASH_REPLAY_COST_UTXOS to measure replay costs")
	}
	e, db, _, _, _, _, _ := positionEngine(t)
	for i := range count {
		var u core.UTXO
		binary.BigEndian.PutUint64(u.TxHash[:], uint64(i)+1)
		binary.BigEndian.PutUint64(u.OneTimePub[:], uint64(i)+1)
		u.TxHash[31], u.BlockHeight = 0xee, 1
		e.utxos.Add(&u)
		testutil.NoError(t, db.PutUTXO(u.TxHash, 0, &store.StoredUTXO{
			TxHash: u.TxHash, OneTimePub: u.OneTimePub, BlockHeight: 1}))
	}
	root, err := os.MkdirTemp(".", ".slash-replay-cost-")
	testutil.NoError(t, err)
	defer func() { testutil.NoError(t, os.RemoveAll(root)) }()
	capture, err := e.CaptureSlashState(0, nil)
	testutil.NoError(t, err)
	dir := filepath.Join(root, "export")
	_, err = capture.Export(dir)
	capture.Release()
	testutil.NoError(t, err)
	restorer := SlashStateRestorer{Rules: e.cfg, WorkDir: root}
	started := time.Now()
	session, err := restorer.RestoreDir(dir)
	testutil.NoError(t, err)
	defer func() { testutil.NoError(t, session.Close()) }()
	t.Logf("import of an export (the former fork cost, without the export): %v", time.Since(started))
	started = time.Now()
	want := sessionRoot(t, session)
	t.Logf("StateRoot: %v", time.Since(started))
	for i := range 3 {
		started = time.Now()
		fork, err := session.ForkAtTip()
		testutil.NoError(t, err)
		t.Logf("ForkAtTip %d: %v", i, time.Since(started))
		if sessionRoot(t, fork) != want {
			t.Fatal("fork changed the state root")
		}
		testutil.NoError(t, fork.Close())
	}
}
