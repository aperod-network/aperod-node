package main

// Offline checkpoint rehearsal on a disposable copy of a node database.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/aperod/aperod/consensus"
	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/store"
)

const (
	// envSlashRehearsalDir switches a non-validator node to rehearsal mode: it
	// finishes startup, exports its tip and exits without joining the network.
	envSlashRehearsalDir = "APEROD_SLASH_REHEARSAL_DIR"
	// envSlashRehearsalSource is a disposable chain.db with later canonical
	// blocks to replay on top of the export, up to envSlashRehearsalTarget.
	envSlashRehearsalSource = "APEROD_SLASH_REHEARSAL_SOURCE"
	envSlashRehearsalTarget = "APEROD_SLASH_REHEARSAL_TARGET"
)

type slashRehearsalStep struct {
	Name    string            `json:"name"`
	Seconds float64           `json:"seconds"`
	PeakRSS uint64            `json:"peak_rss_mb"`
	Height  uint64            `json:"height,omitempty"`
	Root    string            `json:"root,omitempty"`
	Bytes   map[string]uint64 `json:"section_bytes,omitempty"`
	Digests map[string]string `json:"section_digests,omitempty"`
	Note    string            `json:"note,omitempty"`
}

func peakRSSMB() uint64 {
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if fields := strings.Fields(line); len(fields) > 1 && fields[0] == "VmHWM:" {
			kb, _ := strconv.ParseUint(fields[1], 10, 64)
			return kb / 1024
		}
	}
	return 0
}

func writeSlashRehearsalReport(root *os.Root, raw []byte) error {
	if root == nil {
		return fmt.Errorf("slash rehearsal: report root is required")
	}
	file, err := root.OpenFile("report.json", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("slash rehearsal: open report: %w", err)
	}
	written, writeErr := file.Write(raw)
	if writeErr == nil && written != len(raw) {
		writeErr = io.ErrShortWrite
	}
	closeErr := file.Close()
	if writeErr != nil {
		return fmt.Errorf("slash rehearsal: write report: %w", errors.Join(writeErr, closeErr))
	}
	if closeErr != nil {
		return fmt.Errorf("slash rehearsal: close report: %w", closeErr)
	}
	return nil
}

func slashRehearsalTargetValid(exportHeight, target uint64) bool {
	return exportHeight < ^uint64(0) && target > exportHeight+1
}

func runSlashRehearsal(
	dir string, engine *consensus.Engine, db *store.DB, stakeKeyImageV4 uint64,
	extra []byte, extraHeights []uint64, verifier func(*core.TxVerifier) error, log *slog.Logger,
) (runErr error) {
	absoluteDir, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("slash rehearsal: resolve output directory: %w", err)
	}
	dir = absoluteDir
	// #nosec G703 -- this offline rehearsal output root is explicitly selected by the local operator; it is not derived from network input.
	if err := os.Mkdir(dir, 0o700); err != nil {
		return fmt.Errorf("slash rehearsal: directory must be new: %w", err)
	}
	reportRoot, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("slash rehearsal: open output root: %w", err)
	}
	defer func() {
		if closeErr := reportRoot.Close(); closeErr != nil {
			runErr = errors.Join(runErr, fmt.Errorf("slash rehearsal: close output root: %w", closeErr))
		}
	}()
	var steps []slashRehearsalStep
	started := time.Now()
	record := func(step slashRehearsalStep) error {
		step.Seconds, step.PeakRSS = time.Since(started).Seconds(), peakRSSMB()
		steps = append(steps, step)
		log.Info("slash rehearsal step", "name", step.Name, "seconds", step.Seconds,
			"peak_rss_mb", step.PeakRSS, "height", step.Height, "root", step.Root, "note", step.Note)
		raw, err := json.MarshalIndent(steps, "", "  ")
		if err != nil {
			return err
		}
		started = time.Now()
		return writeSlashRehearsalReport(reportRoot, raw)
	}
	describe := func(name string, export *store.SlashStateExport) (slashRehearsalStep, error) {
		root, err := core.ComputeSlashStateRoot(export.Sections)
		step := slashRehearsalStep{Name: name, Height: export.Height, Root: fmt.Sprintf("%x", root),
			Bytes: map[string]uint64{}, Digests: map[string]string{}}
		for i, section := range export.Sections {
			step.Bytes[section.Name] = export.Sizes[i]
			step.Digests[section.Name] = fmt.Sprintf("%x", section.Digest)
		}
		return step, err
	}

	if err := record(slashRehearsalStep{Name: "start"}); err != nil {
		return err
	}
	capture, err := engine.CaptureSlashState(stakeKeyImageV4, extra)
	if err != nil {
		return err
	}
	defer capture.Release()
	committee, err := db.LoadFinalityCommitteeSnapshot(capture.Height / core.EpochLength)
	if err != nil {
		return err
	}
	note := "no committee snapshot for this epoch"
	if committee != nil {
		note = fmt.Sprintf("committee members=%d threshold_ppm=%d", len(committee.Validators), committee.BFTThresholdPPM)
	}
	if err := record(slashRehearsalStep{Name: "capture", Height: capture.Height, Note: note}); err != nil {
		return err
	}
	checkpointDir := filepath.Join(dir, "checkpoint")
	export, err := capture.Export(checkpointDir, extraHeights...)
	if err != nil {
		return err
	}
	capture.Release()
	step, err := describe("export", export)
	if err != nil {
		return err
	}
	if err := record(step); err != nil {
		return err
	}
	sourcePath := os.Getenv(envSlashRehearsalSource)
	if sourcePath == "" {
		return nil
	}

	target, err := strconv.ParseUint(os.Getenv(envSlashRehearsalTarget), 10, 64)
	if err != nil || !slashRehearsalTargetValid(export.Height, target) {
		return fmt.Errorf("slash rehearsal: target height must be above the export")
	}
	source, err := store.OpenReadOnly(sourcePath)
	if err != nil {
		return err
	}
	defer func() { _ = source.Close() }()
	load := func(height uint64) (core.Block, error) {
		var block core.Block
		raw, err := source.GetRawBlockByHeight(height)
		if err == nil {
			err = json.Unmarshal(raw, &block)
		}
		if err != nil {
			return block, fmt.Errorf("slash rehearsal: source block %d: %w", height, err)
		}
		return block, nil
	}
	if block, err := load(export.Height); err != nil || block.Hash() != export.Hash {
		return fmt.Errorf("slash rehearsal: source chain does not contain the export tip: %v", err)
	}
	restorer := engine.SlashStateRestorer(dir, stakeKeyImageV4, extra)
	restorer.ConfigureVerifier = verifier
	session, err := restorer.RestoreDir(checkpointDir)
	if err != nil {
		return err
	}
	defer func() { _ = session.Close() }()
	if err := record(slashRehearsalStep{Name: "restore", Height: export.Height}); err != nil {
		return err
	}
	root, err := session.StateRoot()
	if err != nil {
		return err
	}
	if err := record(slashRehearsalStep{Name: "restored-root", Height: export.Height, Root: fmt.Sprintf("%x", root)}); err != nil {
		return err
	}
	apply := func(height uint64) error {
		block, err := load(height)
		if err != nil {
			return err
		}
		if err := session.ApplyCanonicalBlock(block); err != nil {
			return fmt.Errorf("slash rehearsal: replay block %d: %w", height, err)
		}
		if got, hash := session.Tip(); got != height || hash != block.Hash() {
			return fmt.Errorf("slash rehearsal: replay did not reach block %d", height)
		}
		return nil
	}
	kinds := map[string]uint64{}
	for height := export.Height + 1; height < target; height++ {
		if err := apply(height); err != nil {
			_ = record(slashRehearsalStep{Name: "replay-failed", Height: height, Note: err.Error()})
			return err
		}
		block, err := load(height)
		if err != nil {
			return err
		}
		for _, tx := range block.Txs {
			kinds[fmt.Sprintf("version_%d", tx.Version)]++
		}
		if height%5000 == 0 {
			log.Info("slash rehearsal replay progress", "height", height, "seconds", time.Since(started).Seconds())
		}
	}
	mix, err := json.Marshal(kinds)
	if err != nil {
		return err
	}
	if err := record(slashRehearsalStep{Name: "replay", Height: target - 1, Note: string(mix)}); err != nil {
		return err
	}
	branch, err := session.ForkAtTip()
	if err != nil {
		return err
	}
	if err := record(slashRehearsalStep{Name: "fork", Height: target - 1}); err != nil {
		return err
	}
	candidate, err := load(target)
	if err != nil {
		return err
	}
	verdict := "canonical candidate accepted"
	if err := branch.ValidateCandidate(candidate); err != nil {
		verdict = "canonical candidate rejected: " + err.Error()
	}
	if err := branch.Close(); err != nil {
		return err
	}
	if err := record(slashRehearsalStep{Name: "validate-candidate", Height: target, Note: verdict}); err != nil {
		return err
	}
	if err := apply(target); err != nil {
		return err
	}
	exporter, ok := session.(interface {
		ExportState(string) (*store.SlashStateExport, error)
	})
	if !ok {
		return fmt.Errorf("slash rehearsal: session cannot export")
	}
	replayed, err := exporter.ExportState(filepath.Join(dir, "replayed"))
	if err != nil {
		return err
	}
	step, err = describe("replayed-export", replayed)
	if err != nil {
		return err
	}
	return record(step)
}
