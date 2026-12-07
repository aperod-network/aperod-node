package consensus

import (
	"fmt"
	"math"

	"github.com/aperod/aperod/avm"
	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
)

// ValidateBlockCandidateAtTip runs the deterministic incoming-block gates
// without applying outputs, stake changes, block insertion, votes or durable
// writes. It deliberately does not consult the conflict detector or wall clock.
//
// Historical callers must first restore an isolated engine, UTXOs, registry,
// ledgers and activation configuration to an authenticated parent checkpoint.
// This method verifies the parent identity, NOT provenance/completeness of that
// restored state; it must never be used as a substitute for historical replay.
// Legacy externally priced oracle eras are refused rather than revalidated
// against today's external market price.
func (e *Engine) ValidateBlockCandidateAtTip(parentHash crypto.Hash32, block *core.Block) error {
	if e == nil || e.chain == nil || block == nil {
		return fmt.Errorf("candidate validation: engine, chain and block required")
	}
	e.productionMu.Lock()
	defer e.productionMu.Unlock()
	if e.startupErr != nil {
		return fmt.Errorf("candidate validation: engine startup failed: %w", e.startupErr)
	}
	if e.halted.Load() {
		return fmt.Errorf("candidate validation: consensus engine halted")
	}
	tip := e.chain.Tip()
	if parentHash == (crypto.Hash32{}) || tip == nil || tip.Hash() != parentHash ||
		block.Header.PrevHash != parentHash {
		return fmt.Errorf("candidate validation: engine is not restored at the requested parent")
	}
	if e.cfg.SecurityHardeningActivationHeight == 0 ||
		block.Header.Height < e.cfg.SecurityHardeningActivationHeight {
		return fmt.Errorf("candidate validation: deterministic historical oracle rules required")
	}
	if err := block.ValidateWitnessActivation(e.cfg.WitnessActivationHeight); err != nil {
		return err
	}
	if err := e.checkAuthorityParent(block.Header); err != nil {
		return err
	}
	if err := block.Validate(e.authority(block.Header.ValidatorPub, block.Header.Height)); err != nil {
		return fmt.Errorf("invalid block: %w", err)
	}
	if e.cfg.Registry == nil {
		for _, tx := range block.Txs {
			if tx.IsStake() {
				return fmt.Errorf("candidate validation: stake registry required")
			}
		}
	}
	_, err := e.prepareCandidateAtTip(block)
	return err
}

// prepareCandidateAtTip is shared with live peer acceptance so evidence
// validation cannot silently omit economic, transaction, LPoD, sale or AVM
// gates added there. Structural/header signature checks precede this helper.
func (e *Engine) prepareCandidateAtTip(block *core.Block) (*avm.PreparedBlock, error) {
	tip := e.chain.Tip()
	if tip == nil {
		return nil, fmt.Errorf("no genesis block")
	}
	if tip.Header.Height == math.MaxUint64 || block.Header.Height != tip.Header.Height+1 {
		return nil, fmt.Errorf("block height %d doesn't extend tip %d",
			block.Header.Height, tip.Header.Height)
	}
	if tip.Header.Round == math.MaxUint32 || block.Header.Round != tip.Header.Round+1 {
		return nil, fmt.Errorf("block round %d doesn't extend tip round %d",
			block.Header.Round, tip.Header.Round)
	}
	// Previously AddBlock enforced this only after applying UTXO/stake state.
	// Reject a wrong parent before any stateful transition or preparation.
	if block.Header.PrevHash != tip.Hash() {
		return nil, fmt.Errorf("block %d: prev hash mismatch", block.Header.Height)
	}
	if !e.isKnownValidator(block.Header.ValidatorPub) {
		return nil, fmt.Errorf("block from unknown validator %s", block.Header.ValidatorPub.ID())
	}
	if expected := e.proposerAt(block.Header.Round); expected != nil {
		if !expected.Equals(block.Header.ValidatorPub) {
			return nil, fmt.Errorf("block round %d: producer %s is not the scheduled proposer %s",
				block.Header.Round, block.Header.ValidatorPub.ID(), expected.ID())
		}
	}
	if err := e.checkOraclePriceDeviation(block); err != nil {
		return nil, fmt.Errorf("oracle price check failed: %w", err)
	}
	if err := blockKeyImageCheck(block); err != nil {
		return nil, fmt.Errorf("block key-image check failed: %w", err)
	}
	if err := e.validateCoinbasePolicy(block); err != nil {
		return nil, fmt.Errorf("block %d: coinbase policy violation: %w", block.Header.Height, err)
	}
	if err := e.validateBlockEconomics(block); err != nil {
		return nil, fmt.Errorf("block %d: fee policy violation: %w", block.Header.Height, err)
	}
	if err := e.validateRingCTV4Activation(block); err != nil {
		return nil, fmt.Errorf("block %d: RingCT activation policy violation: %w", block.Header.Height, err)
	}
	// TxVerifier skips registry operations, so the ordered stake dry-run must
	// check their signatures, collateral, limits and duplicate inputs itself.
	if e.cfg.Registry != nil {
		if err := e.cfg.Registry.ValidateBlockStakeTxs(block.Txs, block.Header.Height); err != nil {
			return nil, fmt.Errorf("block %d: stake validation failed: %w", block.Header.Height, err)
		}
	}
	// Verification is mandatory. Missing verification is a configuration
	// failure, never permission to accept inflation or forged transactions.
	if e.txVerifier == nil {
		return nil, fmt.Errorf("tx verifier not configured: refusing to accept block %d without cryptographic verification",
			block.Header.Height)
	}
	if err := e.verifyBlockWithSales(block); err != nil {
		return nil, fmt.Errorf("tx crypto verification failed: %w", err)
	}
	prepared, err := e.prepareAVMBlock(block)
	if err != nil {
		return nil, fmt.Errorf("block %d: AVM execution failed: %w", block.Header.Height, err)
	}
	return prepared, nil
}
