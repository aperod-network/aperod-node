package api

import (
	"errors"
	"testing"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/store"
)

type metadataBlockReader struct {
	block *core.Block
	size  int
	calls int
	err   error
}

func (reader *metadataBlockReader) ReadCanonicalBlockBoundedWithSize(_ uint64, limit int) (*core.Block, int, error) {
	reader.calls++
	if reader.size > limit {
		return nil, 0, errors.New("decode limit")
	}
	return reader.block, reader.size, reader.err
}

func metadataFixture() (*core.Block, *store.StoredUTXO) {
	output := core.Output{
		OneTimePub: crypto.Point32{2}, TxPubKey: crypto.Point32{3},
		AmountBinding: &crypto.AmountBinding{},
	}
	tx := core.Transaction{Version: core.TxVersionAmountBinding, Outputs: []core.Output{output}}
	block := &core.Block{Header: core.BlockHeader{Height: 7}, Txs: []core.Transaction{tx}}
	return block, &store.StoredUTXO{
		TxHash: tx.Hash(), OutputIndex: 0, BlockHeight: 7, OneTimePub: output.OneTimePub,
		TxPubKey: output.TxPubKey, AmountCommit: output.AmountCommit, EncAmount: output.EncAmount,
	}
}

func TestWalletBoundOutputMetadataSurvivesEventsAndPinnedLookup(t *testing.T) {
	block, utxo := metadataFixture()
	events, err := walletBlockEvents(block, nil)
	if err != nil {
		t.Fatal(err)
	}
	wire := events[0]["output"].(map[string]interface{})
	if wire["tx_version"] != uint8(13) || wire["amount_binding"] != block.Txs[0].Outputs[0].AmountBinding {
		t.Fatal("event dropped public opening metadata")
	}
	source := &metadataBlockReader{block: block, size: 100}
	reader := walletOutputMetadataReader{read: source}
	for i := 0; i < 2; i++ {
		pinned := map[string]interface{}{}
		if err := reader.attach(pinned, utxo); err != nil {
			t.Fatal(err)
		}
		if pinned["tx_version"] != wire["tx_version"] || pinned["amount_binding"] != wire["amount_binding"] {
			t.Fatal("pinned lookup lost version or proof")
		}
	}
	if source.calls != 1 {
		t.Fatal("repeated outputs decoded the same block again")
	}
}

func TestWalletBoundOutputMetadataFailsClosed(t *testing.T) {
	for _, change := range []string{"missing-body", "missing-tx", "missing-proof", "index", "different-output", "budget"} {
		t.Run(change, func(t *testing.T) {
			block, utxo := metadataFixture()
			source := &metadataBlockReader{block: block, size: 100}
			reader := walletOutputMetadataReader{read: source}
			switch change {
			case "missing-body":
				source.err = errors.New("pruned body")
			case "missing-tx":
				utxo.TxHash[0] ^= 1
			case "missing-proof":
				block.Txs[0].Outputs[0].AmountBinding = nil
				utxo.TxHash = block.Txs[0].Hash()
			case "index":
				utxo.OutputIndex = 1
			case "different-output":
				utxo.OneTimePub[0] ^= 1
			case "budget":
				reader.bytes = walletChangesMaxDecodeBytes
			}
			if err := reader.attach(map[string]interface{}{}, utxo); err == nil {
				t.Fatal("accepted incomplete or mismatched canonical metadata")
			}
		})
	}
	block, _ := metadataFixture()
	block.Txs[0].Outputs[0].AmountBinding = nil
	if _, err := walletBlockEvents(block, nil); err == nil {
		t.Fatal("delta accepted bound output without proof")
	}
}

func TestWalletMetadataPreservesLegacyOpeningWithoutReadingPrunedBody(t *testing.T) {
	for _, transparent := range []bool{true, false} {
		_, utxo := metadataFixture()
		if transparent {
			utxo.TxPubKey = crypto.Point32{}
		} else {
			utxo.EncAmount[0] = 1
		}
		source := &metadataBlockReader{err: errors.New("legacy body unavailable")}
		reader := walletOutputMetadataReader{read: source}
		if err := reader.attach(map[string]interface{}{}, utxo); err != nil || source.calls != 0 {
			t.Fatal("required pruned body for an existing legacy opening path")
		}
	}
}
