package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/syndtr/goleveldb/leveldb/util"

	"github.com/aperod/aperod/internal/testutil"
)

// replayTestDir stays on the source filesystem: the worker keeps the node's
// 5 GiB free-space reserve, which a small tmpfs cannot satisfy.
func replayTestDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(".", ".slash-replay-test-")
	testutil.NoError(t, err)
	t.Cleanup(func() { testutil.NoError(t, os.RemoveAll(dir)) })
	return dir
}

func runReplayJob(t *testing.T, limits SlashReplayLimits, job SlashReplayJob) error {
	t.Helper()
	root := replayTestDir(t)
	worker, err := NewSlashReplayWorker(root, limits)
	testutil.NoError(t, err)
	done, err := worker.Start(context.Background(), job)
	testutil.NoError(t, err)
	result := <-done
	if left, err := os.ReadDir(root); err != nil || len(left) != 0 {
		t.Fatalf("temporary replay state left behind: %d %v", len(left), err)
	}
	return result
}

func pollGuard(guard func() error) error {
	for {
		if err := guard(); err != nil {
			// Verification layers flatten causes into text.
			return fmt.Errorf("candidate failed: %v", err)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestSlashReplayWorkerEnforcesTimeAndDiskLimits(t *testing.T) {
	err := runReplayJob(t, SlashReplayLimits{MaxDuration: 50 * time.Millisecond, MaxDiskBytes: 1 << 30},
		func(_ string, guard func() error) error { return pollGuard(guard) })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("time limit: %v", err)
	}
	err = runReplayJob(t, SlashReplayLimits{MaxDuration: time.Minute, MaxDiskBytes: 1000},
		func(dir string, guard func() error) error {
			if err := os.WriteFile(filepath.Join(dir, "state"), make([]byte, 2000), 0o600); err != nil {
				return err
			}
			return pollGuard(guard)
		})
	if !errors.Is(err, ErrSlashReplayDiskLimit) {
		t.Fatalf("disk limit: %v", err)
	}
	err = runReplayJob(t, SlashReplayLimits{MaxDuration: time.Minute, MaxDiskBytes: 1000},
		func(string, func() error) error { panic("boom") })
	if err == nil {
		t.Fatal("panic was not reported")
	}
	if _, err := NewSlashReplayWorker(replayTestDir(t), SlashReplayLimits{MaxDuration: time.Second}); err == nil {
		t.Fatal("unbounded disk accepted")
	}
}

func TestSlashReplayWorkerRejectsNilContextAndUnavailableWorker(t *testing.T) {
	root := replayTestDir(t)
	worker, err := NewSlashReplayWorker(root,
		SlashReplayLimits{MaxDuration: time.Second, MaxDiskBytes: 1 << 20})
	testutil.NoError(t, err)

	ran := make(chan struct{}, 1)
	job := func(string, func() error) error {
		ran <- struct{}{}
		return nil
	}
	var nilContext context.Context
	//lint:ignore SA1012 This test verifies that invalid nil contexts are rejected before worker startup.
	if done, err := worker.Start(nilContext, job); err == nil || done != nil {
		t.Fatalf("nil context accepted: done=%v err=%v", done, err)
	}
	if done, err := (*SlashReplayWorker)(nil).Start(context.Background(), job); err == nil || done != nil {
		t.Fatalf("nil worker accepted: done=%v err=%v", done, err)
	}
	select {
	case <-ran:
		t.Fatal("job ran without a valid worker context")
	default:
	}
	if left, err := os.ReadDir(root); err != nil || len(left) != 0 {
		t.Fatalf("rejected replay created state: entries=%d err=%v", len(left), err)
	}
}

func TestSlashReplayDiskUsageCountsHardLinksOnce(t *testing.T) {
	dir := t.TempDir()
	testutil.NoError(t, os.WriteFile(filepath.Join(dir, "a"), make([]byte, 4096), 0o600))
	testutil.NoError(t, os.Link(filepath.Join(dir, "a"), filepath.Join(dir, "b")))
	used, err := slashReplayDiskUsage(dir)
	testutil.NoError(t, err)
	if used != 4096 {
		t.Fatalf("used %d", used)
	}
}

func TestCloneDisposableSharesTablesAndStaysIndependent(t *testing.T) {
	root := t.TempDir()
	source, err := Open(filepath.Join(root, "source"))
	testutil.NoError(t, err)
	defer func() { testutil.NoError(t, source.Close()) }()
	testutil.NoError(t, source.PutMeta("shared", []byte("before")))
	// The first clone's reopen flushes the journal into a table file.
	warm, err := source.CloneDisposable(filepath.Join(root, "warm"))
	testutil.NoError(t, err)
	testutil.NoError(t, warm.Close())
	clone, err := source.CloneDisposable(filepath.Join(root, "clone"))
	testutil.NoError(t, err)
	defer func() { testutil.NoError(t, clone.Close()) }()

	tables, err := filepath.Glob(filepath.Join(root, "clone", "*.ldb"))
	testutil.NoError(t, err)
	if len(tables) == 0 {
		t.Fatal("no table file to share")
	}
	a, err := os.Stat(tables[0])
	testutil.NoError(t, err)
	b, err := os.Stat(filepath.Join(root, "source", filepath.Base(tables[0])))
	testutil.NoError(t, err)
	if !os.SameFile(a, b) {
		t.Fatal("table file was copied instead of linked")
	}

	testutil.NoError(t, source.PutMeta("shared", []byte("source")))
	testutil.NoError(t, clone.PutMeta("shared", []byte("clone")))
	testutil.NoError(t, source.db.CompactRange(util.Range{}))
	testutil.NoError(t, clone.db.CompactRange(util.Range{}))
	for db, want := range map[*DB]string{source: "source", clone: "clone"} {
		got, err := db.GetMeta("shared")
		testutil.NoError(t, err)
		if !bytes.Equal(got, []byte(want)) {
			t.Fatalf("got %q want %q", got, want)
		}
	}
	if _, err := source.CloneDisposable(filepath.Join(root, "clone")); err == nil {
		t.Fatal("existing destination accepted")
	}
	if _, err := source.GetMeta("shared"); err != nil {
		t.Fatalf("source unusable after refused clone: %v", err)
	}
}
