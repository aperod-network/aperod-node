package store

import (
	"bytes"
	"errors"
	"fmt"
	"sync"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

// SlashStateArchiveRestorer must restore all consensus domains from the
// verified archive into a disposable, isolated replay session. It must not
// attach the session to the live node database or publish side effects.
type SlashStateArchiveRestorer func(*SlashStateCheckpointArchive) (SlashReplaySession, error)

// NewSlashStateCheckpointReplayOpener binds proof verification to a complete,
// quorum-authenticated archive and an application-specific isolated restorer.
// The restorer remains responsible for parsing each section with the versioned
// canonical schema; this function verifies that restored tip and root match.
func NewSlashStateCheckpointReplayOpener(
	path string,
	genesis crypto.Hash32,
	activationHeight uint64,
	committee []crypto.ValidatorPubKey,
	thresholdPPM uint32,
	restore SlashStateArchiveRestorer,
) SlashReplayOpen {
	pinnedCommittee := make([]crypto.ValidatorPubKey, len(committee))
	for i, validator := range committee {
		pinnedCommittee[i] = append(crypto.ValidatorPubKey(nil), validator...)
	}
	return func(requested core.SlashStateCheckpoint) (SlashReplaySession, error) {
		if restore == nil {
			return nil, fmt.Errorf("slash checkpoint replay: isolated state restorer is required")
		}
		archive, err := OpenSlashStateCheckpointArchive(
			path, genesis, activationHeight, requested.BlockHash, pinnedCommittee, thresholdPPM,
		)
		if err != nil {
			return nil, err
		}
		archivedBytes, archivedErr := archive.Checkpoint.MarshalBinary()
		requestedBytes, requestedErr := requested.MarshalBinary()
		if archivedErr != nil || requestedErr != nil ||
			!bytes.Equal(archivedBytes, requestedBytes) {
			_ = archive.Close()
			return nil, fmt.Errorf("slash checkpoint replay: requested checkpoint differs from archived certificate")
		}
		session, err := restore(archive)
		if err != nil {
			var closeErr error
			if session != nil {
				closeErr = session.Close()
			}
			closeErr = errors.Join(closeErr, archive.Close())
			return nil, errors.Join(fmt.Errorf("slash checkpoint replay: restore isolated state: %w", err), closeErr)
		}
		if session == nil {
			_ = archive.Close()
			return nil, fmt.Errorf("slash checkpoint replay: restorer returned a nil session")
		}
		height, hash := session.Tip()
		root, rootErr := session.StateRoot()
		if height != requested.Height || hash != requested.BlockHash ||
			rootErr != nil || root != requested.StateRoot {
			closeErr := errors.Join(session.Close(), archive.Close())
			return nil, errors.Join(
				fmt.Errorf("slash checkpoint replay: restored tip or complete state root differs from checkpoint: root error=%v", rootErr),
				closeErr,
			)
		}
		return &slashArchiveOwnedReplaySession{SlashReplaySession: session, archive: archive}, nil
	}
}

type slashArchiveOwnedReplaySession struct {
	SlashReplaySession
	archive *SlashStateCheckpointArchive
	once    sync.Once
	err     error
}

func (s *slashArchiveOwnedReplaySession) Close() error {
	if s == nil {
		return nil
	}
	s.once.Do(func() {
		s.err = errors.Join(s.SlashReplaySession.Close(), s.archive.Close())
	})
	return s.err
}
