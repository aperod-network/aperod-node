package consensus

import "github.com/aperod/aperod/core"

func (e *Engine) slashSettlementActive(height uint64) bool {
	activation := e.cfg.StakeSlashSettlementV2ActivationHeight
	return activation != 0 && height >= activation &&
		e.cfg.Registry != nil && e.cfg.Store != nil && e.cfg.SlashBlockProofVerifier != nil
}

// recordSlashEvidence keeps only evidence whose two complete block bodies have
// already passed authenticated historical-state replay.
func (e *Engine) recordSlashEvidence(block *core.Block) {
	height := block.Header.Height
	tip := e.chain.Tip()
	if tip == nil || !e.slashSettlementActive(height) || height > tip.Header.Height {
		return
	}
	canonical := e.chain.GetByHeight(height)
	if canonical == nil {
		return
	}
	verified, err := e.cfg.SlashBlockProofVerifier(
		core.SlashBlockProof{First: canonical.Header, Second: block.Header}, tip.Header.Height+1)
	if err != nil {
		return // not a double proposal
	}
	if !verified.FullBodiesVerified() {
		return // header-only equivocation is not financial slash evidence
	}
	if err := e.cfg.Store.SaveSlashHeaderEvidence(verified.EventID(), verified.Evidence()); err != nil {
		e.log.Error("failed to persist double-proposal evidence", "height", height, "err", err)
		return
	}
	e.log.Warn("recorded double-proposal evidence",
		"validator", block.Header.ValidatorPub.ID(), "height", height)
}

// slashSettlementTxs selects at most one offense to settle at height. A due
// correlation goes first; otherwise the first includable saved proof.
func (e *Engine) slashSettlementTxs(height uint64) []core.Transaction {
	if !e.slashSettlementActive(height) {
		return nil
	}
	registry := e.cfg.Registry
	usable := func(txs []core.Transaction, err error) bool {
		if err == nil && len(txs) > 0 {
			err = registry.ValidateBlockStakeTxs(txs, height)
		}
		if err != nil {
			e.log.Warn("slash settlement not includable", "height", height, "err", err)
		}
		return err == nil && len(txs) > 0
	}
	for _, id := range registry.DueStakeSlashCorrelationEventsV2(height) {
		if txs, err := registry.BuildStakeSlashCorrelationSettlementTxsV2(id, height); usable(txs, err) {
			return txs
		}
	}
	ids, proofs, err := e.cfg.Store.ListSlashHeaderEvidence()
	if err != nil {
		e.log.Error("failed to list double-proposal evidence", "err", err)
		return nil
	}
	for i, proof := range proofs {
		if _, recorded := registry.GetSlashedEvent(ids[i]); recorded {
			continue
		}
		if txs, err := registry.BuildStakeSlashBaseSettlementFromProofV2(proof, height); usable(txs, err) {
			return txs
		}
	}
	return nil
}

// withSlashSettlement adds the settlement to a proposal. Stake changes cannot
// share its block, so pending stake transactions wait for the next one.
func (e *Engine) withSlashSettlement(txs []core.Transaction, height uint64) []core.Transaction {
	settlement := e.slashSettlementTxs(height)
	if len(settlement) == 0 {
		return txs
	}
	kept := make([]core.Transaction, 0, len(txs)+len(settlement))
	for _, tx := range txs {
		if !tx.IsStake() && !tx.IsStakeSlashSettlement() {
			kept = append(kept, tx)
		}
	}
	return append(kept, settlement...)
}
