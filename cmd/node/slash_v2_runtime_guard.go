package main

import "fmt"

// refuseSlashSettlementV2ActivationUntilFullReplayIsWired prevents the node
// from advertising monetary slash activation while startup still has only a
// header detector. Full-state replay is a separate capability from detection.
func refuseSlashSettlementV2ActivationUntilFullReplayIsWired(activation uint64) error {
	if activation == 0 {
		return nil
	}
	return fmt.Errorf(
		"stake slash settlement v2 activation at height %d refused: production full-state replay verifier is not wired",
		activation,
	)
}
