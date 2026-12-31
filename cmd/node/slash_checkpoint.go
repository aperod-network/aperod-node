package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"

	"github.com/aperod/aperod/consensus"
	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/store"
)

const (
	envSlashCheckpointActivation = "APEROD_SLASH_CHECKPOINT_ACTIVATION"
	envSlashCheckpointDir        = "APEROD_SLASH_CHECKPOINT_DIR"
)

// slashCheckpointRequest is the opt-in, one-off export at activation-1. It is
// disabled unless both environment variables are set.
type slashCheckpointRequest struct {
	activation uint64
	dir        string
}

func parseSlashCheckpointRequest(activation, dir string) (slashCheckpointRequest, error) {
	if activation == "" && dir == "" {
		return slashCheckpointRequest{}, nil
	}
	height, err := strconv.ParseUint(activation, 10, 64)
	if err != nil || height < 2 || height%core.EpochLength != 0 || dir == "" {
		return slashCheckpointRequest{}, fmt.Errorf(
			"%s must be an epoch-boundary height and %s a new directory",
			envSlashCheckpointActivation, envSlashCheckpointDir)
	}
	return slashCheckpointRequest{activation: height, dir: dir}, nil
}

// capture runs inside OnBlockAccepted: it only pins the state there and writes
// the export in the background. Failures never affect block acceptance.
func (r slashCheckpointRequest) capture(
	engine *consensus.Engine, db *store.DB, height, stakeKeyImageV4 uint64,
	extra []byte, extraHeights []uint64, signer *crypto.LockedValidatorKey, log *slog.Logger,
) {
	if r.activation == 0 || height != r.activation-1 {
		return
	}
	committee, err := db.LoadFinalityCommitteeSnapshot(height / core.EpochLength)
	if err != nil || committee == nil {
		log.Error("slash checkpoint export skipped: committee snapshot unavailable", "height", height, "err", err)
		return
	}
	capture, err := engine.CaptureSlashStateForActivationInCallback(
		r.activation, stakeKeyImageV4, extra,
	)
	if err != nil {
		log.Error("slash checkpoint capture failed", "height", height, "err", err)
		return
	}
	go func() {
		defer capture.Release()
		parent := filepath.Dir(r.dir)
		capture.Guard = func() error { return store.CheckSlashStateExportSpace(parent) }
		if err := consensus.WriteSlashStateExport(
			r.dir, capture, r.activation, *committee, signer, extraHeights...); err != nil {
			log.Error("slash checkpoint export failed", "height", height, "err", err)
			return
		}
		log.Info("slash checkpoint export written", "height", height, "dir", r.dir)
	}()
}

// runAssembleSlashCheckpoint implements
// --assemble-slash-checkpoint <new-archive-dir> <validator-export-dir>...
func runAssembleSlashCheckpoint(args []string) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: --assemble-slash-checkpoint <new-archive-dir> and one or more <export-dir> arguments")
	}
	checkpoint, err := consensus.AssembleSlashStateArchive(context.Background(), args[0], args[1:])
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(os.Stdout, "slash checkpoint archive: height=%d block=%x state_root=%x signatures=%d\n",
		checkpoint.Height, checkpoint.BlockHash, checkpoint.StateRoot, len(checkpoint.Attestations)); err != nil {
		return fmt.Errorf("write slash checkpoint summary: %w", err)
	}
	return nil
}
