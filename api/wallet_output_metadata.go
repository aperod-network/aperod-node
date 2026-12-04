package api

import (
	"fmt"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/store"
)

type walletCanonicalOutputReader interface {
	ReadCanonicalBlockBoundedWithSize(uint64, int) (*core.Block, int, error)
}

// Request-local cache and aggregate budget. Never consult the mutable chain's
// in-memory window when opening an output from a pinned wallet snapshot.
type walletOutputMetadataReader struct {
	read   walletCanonicalOutputReader
	blocks map[uint64]*core.Block
	bytes  int
}

func publicWalletOutputMetadata(tx *core.Transaction, index uint32) (map[string]interface{}, error) {
	if !outputIndexInRange(index, len(tx.Outputs)) {
		return nil, fmt.Errorf("canonical output index is out of range")
	}
	binding := tx.Outputs[index].AmountBinding
	if (tx.Version == core.TxVersionAmountBinding || tx.Version == core.TxVersionAVMAmountBinding) && binding == nil {
		return nil, fmt.Errorf("canonical amount-binding proof unavailable")
	}
	result := map[string]interface{}{"tx_version": uint8(tx.Version)}
	if binding != nil {
		result["amount_binding"] = binding
	}
	return result, nil
}

func (reader *walletOutputMetadataReader) attach(output map[string]interface{}, utxo *store.StoredUTXO) error {
	// Legacy encrypted amounts and transparent indexed payouts already have an
	// opening path. Do not require pruned legacy bodies to serve those outputs.
	if utxo.TxPubKey == (crypto.Point32{}) || utxo.EncAmount != ([8]byte{}) {
		return nil
	}
	block := reader.blocks[utxo.BlockHeight]
	if block == nil {
		remaining := walletChangesMaxDecodeBytes - reader.bytes
		if remaining <= 0 {
			return fmt.Errorf("wallet output metadata decode budget exhausted")
		}
		if remaining > walletChangesMaxBlockBytes {
			remaining = walletChangesMaxBlockBytes
		}
		var size int
		var err error
		block, size, err = reader.read.ReadCanonicalBlockBoundedWithSize(utxo.BlockHeight, remaining)
		if err != nil {
			return fmt.Errorf("canonical output metadata unavailable: %w", err)
		}
		if block == nil || block.Header.Height != utxo.BlockHeight || size < 1 || size > remaining {
			return fmt.Errorf("invalid canonical output metadata read")
		}
		reader.bytes += size
		if reader.blocks == nil {
			reader.blocks = make(map[uint64]*core.Block)
		}
		reader.blocks[utxo.BlockHeight] = block
	}
	for i := range block.Txs {
		tx := &block.Txs[i]
		if tx.Hash() != utxo.TxHash {
			continue
		}
		metadata, err := publicWalletOutputMetadata(tx, utxo.OutputIndex)
		if err != nil {
			return err
		}
		canonical := tx.Outputs[utxo.OutputIndex]
		if canonical.OneTimePub != utxo.OneTimePub || canonical.TxPubKey != utxo.TxPubKey ||
			canonical.AmountCommit != utxo.AmountCommit || canonical.EncAmount != utxo.EncAmount {
			return fmt.Errorf("indexed output differs from canonical output")
		}
		for key, value := range metadata {
			output[key] = value
		}
		return nil
	}
	return fmt.Errorf("output transaction is absent from canonical block")
}
