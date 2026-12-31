package main

import "fmt"

// refuseSlashSettlementV2ActivationUntilFullReplayIsWired prevents both normal
// startup and config-only validation from accepting a monetary activation
// while production has no full-state replay verifier.
func refuseSlashSettlementV2ActivationUntilFullReplayIsWired(activation uint64) error {
	if activation == 0 {
		return nil
	}
	return fmt.Errorf(
		"stake slash settlement v2 activation at height %d refused: production full-state replay pipeline is not wired and verified",
		activation,
	)
}
