package consensus

import "github.com/aperod/aperod/core"

// produceBlock is a TEST-ONLY signed fixture helper. Runtime production builds
// an unsigned draft and signs in tick only after validation and reservation.
// Tests needing the actual signing-safety boundary must exercise tick.
func (e *Engine) produceBlock(height, round uint64, parent *core.Block) (*core.Block, error) {
	block, err := e.buildUnsignedBlock(height, round, parent)
	if err != nil {
		return nil, err
	}
	if err := block.Header.Sign(e.cfg.MyKey.PrivKey()); err != nil {
		return nil, err
	}
	return block, nil
}
