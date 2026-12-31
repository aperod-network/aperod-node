package store

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ErrSlashReplayBusy means a replay is already running; nothing was queued.
var ErrSlashReplayBusy = errors.New("slash replay: another replay is already running")

// ErrSlashReplayDiskLimit means the replay outgrew its disk budget.
var ErrSlashReplayDiskLimit = errors.New("slash replay: disk budget exceeded")

const slashReplayDiskPollInterval = 200 * time.Millisecond

// SlashReplayLimits bounds one background replay. Both limits are required.
// They are enforced cooperatively: the guard is polled between canonical blocks
// and during state export and import, so one poll interval can be overshot.
type SlashReplayLimits struct {
	MaxDuration  time.Duration
	MaxDiskBytes uint64
}

// SlashReplayJob must keep every disposable file below workDir and return the
// error of guard as soon as it fails.
type SlashReplayJob func(workDir string, guard func() error) error

// SlashReplayWorker runs at most one replay at a time on its own goroutine.
// Block acceptance must only ever call Start, which never waits for a replay.
type SlashReplayWorker struct {
	root   string
	limits SlashReplayLimits
	slot   chan struct{}
}

// NewSlashReplayWorker uses root, which must not hold live data, for the
// temporary state of each job.
func NewSlashReplayWorker(root string, limits SlashReplayLimits) (*SlashReplayWorker, error) {
	if root == "" || limits.MaxDuration <= 0 || limits.MaxDiskBytes == 0 {
		return nil, fmt.Errorf("slash replay: work directory, time limit and disk limit are required")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("slash replay: work directory: %w", err)
	}
	return &SlashReplayWorker{root: root, limits: limits, slot: make(chan struct{}, 1)}, nil
}

// Start launches job and returns at once. The channel receives exactly one
// result after the job's temporary directory has been removed. Canceling ctx
// stops the job at its next guard poll.
func (w *SlashReplayWorker) Start(ctx context.Context, job SlashReplayJob) (<-chan error, error) {
	if w == nil || w.slot == nil {
		return nil, fmt.Errorf("slash replay: worker is unavailable")
	}
	if ctx == nil {
		return nil, fmt.Errorf("slash replay: context is required")
	}
	if job == nil {
		return nil, fmt.Errorf("slash replay: job is required")
	}
	select {
	case w.slot <- struct{}{}:
	default:
		return nil, ErrSlashReplayBusy
	}
	done := make(chan error, 1)
	go func() {
		err := w.run(ctx, job)
		<-w.slot
		done <- err
	}()
	return done, nil
}

func (w *SlashReplayWorker) run(ctx context.Context, job SlashReplayJob) (err error) {
	ctx, cancel := context.WithTimeout(ctx, w.limits.MaxDuration)
	defer cancel()
	dir, err := os.MkdirTemp(w.root, "slash-replay-job-")
	if err != nil {
		return fmt.Errorf("slash replay: work directory: %w", err)
	}
	var mu sync.Mutex
	var tripped error
	var polled time.Time
	guard := func() error {
		mu.Lock()
		defer mu.Unlock()
		if tripped != nil {
			return tripped
		}
		if err := ctx.Err(); err != nil {
			tripped = fmt.Errorf("slash replay: stopped: %w", err)
		} else if time.Since(polled) >= slashReplayDiskPollInterval {
			used, err := slashReplayDiskUsage(dir)
			switch {
			case err != nil:
				tripped = fmt.Errorf("slash replay: measure disk usage: %w", err)
			case used > w.limits.MaxDiskBytes:
				tripped = fmt.Errorf("%w: %d of %d bytes", ErrSlashReplayDiskLimit, used, w.limits.MaxDiskBytes)
			default:
				// Also keeps the node's reserved free-space headroom.
				tripped = CheckSlashStateExportSpace(dir)
			}
			polled = time.Now()
		}
		return tripped
	}
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("slash replay: job panicked: %v", p)
		}
		mu.Lock()
		if err != nil && tripped != nil && !errors.Is(err, tripped) {
			// Callers below may flatten the cause into text.
			err = errors.Join(tripped, err)
		}
		mu.Unlock()
		err = errors.Join(err, os.RemoveAll(dir))
	}()
	if err := guard(); err != nil {
		return err
	}
	return job(dir, guard)
}

// slashReplayDiskUsage sums the files below dir, counting hard links once.
func slashReplayDiskUsage(dir string) (uint64, error) {
	var total uint64
	seen := map[fileIdentity]bool{}
	err := filepath.WalkDir(dir, func(_ string, entry fs.DirEntry, err error) error {
		if err == nil && entry.Type().IsRegular() {
			var info fs.FileInfo
			if info, err = entry.Info(); err == nil {
				if id, ok := identifyFile(info); !ok || !seen[id] {
					seen[id] = ok
					total += uint64(info.Size()) // #nosec G115 -- sizes are non-negative
				}
			}
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	})
	return total, err
}

type guardedReader struct {
	source io.Reader
	guard  func() error
}

func (r guardedReader) Read(p []byte) (int, error) {
	if err := r.guard(); err != nil {
		return 0, err
	}
	return r.source.Read(p)
}

// GuardSlashReplayReader aborts reads of source once guard fails.
func GuardSlashReplayReader(source io.Reader, guard func() error) io.Reader {
	if guard == nil {
		return source
	}
	return guardedReader{source: source, guard: guard}
}
