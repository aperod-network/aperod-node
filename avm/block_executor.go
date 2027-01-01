package avm

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/store"
)

var (
	codePrefix    = []byte{0xff, 'a', 'v', 'm', '/', 'c', '/'}
	noncePrefix   = []byte{0xff, 'a', 'v', 'm', '/', 'n', '/'}
	receiptPrefix = []byte{0xff, 'a', 'v', 'm', '/', 'r', '/'}
)

// Receipt records the execution effects of one AVM transaction.
type Receipt struct {
	TxHash      crypto.Hash32
	ContractID  crypto.Hash32
	GasUsed     uint64
	ReturnData  []byte
	StateWrites int
}

// PreparedBlock contains deterministic AVM effects that have not yet reached
// durable state. Consensus must persist Writes atomically with the block body,
// canonical height index and tip.
type PreparedBlock struct {
	LPoD               *store.LPoDSettlement
	Sale               *store.SaleSettlement
	Height             uint64
	BlockHash          crypto.Hash32
	Receipts           []Receipt
	Writes             []Write
	WriteSetCommitment crypto.Hash32
}

// BlockExecutor derives a block's AVM effects over a backing store.
type BlockExecutor struct {
	store                             Store
	securityHardeningActivationHeight uint64
}

// TransactionError identifies the transaction whose AVM execution made a
// candidate block invalid. Producers may omit that transaction and retry;
// validators must continue rejecting the received block as a whole.
type TransactionError struct {
	Index         int
	Deterministic bool
	Err           error
}

func (e *TransactionError) Error() string {
	return fmt.Sprintf("avm: transaction at block index %d: %v", e.Index, e.Err)
}

func (e *TransactionError) Unwrap() error { return e.Err }

func transactionError(index int, height uint64, stage string, err error) error {
	return &TransactionError{
		Index: index,
		Err:   fmt.Errorf("avm: block %d tx[%d] %s: %w", height, index, stage, err),
	}
}

func invalidTransactionError(index int, height uint64, stage string, err error) error {
	return &TransactionError{
		Index:         index,
		Deterministic: true,
		Err:           fmt.Errorf("avm: block %d tx[%d] %s: %w", height, index, stage, err),
	}
}

// NewBlockExecutor creates a block executor with the historical nesting policy.
func NewBlockExecutor(store Store) *BlockExecutor {
	return &BlockExecutor{store: store}
}

// NewBlockExecutorWithSecurityHardening activates the bounded consensus AVM
// nesting rule at the coordinated hardening height. A zero height preserves
// historical replay behavior.
func NewBlockExecutorWithSecurityHardening(store Store, activationHeight uint64) *BlockExecutor {
	return &BlockExecutor{
		store:                             store,
		securityHardeningActivationHeight: activationHeight,
	}
}

// PrepareBlock derives pending effects without committing the backing store.
func (e *BlockExecutor) PrepareBlock(ctx context.Context, block *core.Block) (*PreparedBlock, error) {
	if block == nil {
		return nil, fmt.Errorf("avm: nil block")
	}
	overlay := NewOverlayStore(e.store)
	engine := NewEngine(overlay)
	defer closeRuntimeResource(ctx, engine, "block engine", slog.Default())
	prepared := &PreparedBlock{
		Height:    block.Header.Height,
		BlockHash: block.Hash(),
	}

	for index := range block.Txs {
		tx := &block.Txs[index]
		if !tx.IsAVM() {
			continue
		}
		if err := tx.AVM.Validate(); err != nil {
			return nil, invalidTransactionError(index, block.Header.Height, "payload", err)
		}
		payload := tx.AVM
		expectedNonce, err := loadNonce(overlay, payload.Signer)
		if err != nil {
			return nil, transactionError(index, block.Header.Height, "nonce read", err)
		}
		if payload.Nonce != expectedNonce {
			return nil, invalidTransactionError(index, block.Header.Height, "nonce",
				fmt.Errorf("got %d, expected %d", payload.Nonce, expectedNonce))
		}

		var code []byte
		switch payload.Action {
		case core.AVMDeployContract:
			code = payload.Code
			if _, exists, getErr := overlay.Get(contractCodeKey(payload.ContractID)); getErr != nil {
				return nil, transactionError(index, block.Header.Height, "contract lookup", getErr)
			} else if exists {
				return nil, invalidTransactionError(index, block.Header.Height, "contract lookup",
					fmt.Errorf("contract already exists"))
			}
		case core.AVMExecuteContract:
			var exists bool
			code, exists, err = overlay.Get(contractCodeKey(payload.ContractID))
			if err != nil {
				return nil, transactionError(index, block.Header.Height, "load code", err)
			}
			if !exists {
				return nil, invalidTransactionError(index, block.Header.Height, "load code", fmt.Errorf("contract not found"))
			}
		default:
			return nil, invalidTransactionError(index, block.Header.Height, "action", fmt.Errorf("unknown action"))
		}

		accessList := make([]Access, len(payload.AccessList))
		for i, access := range payload.AccessList {
			accessList[i] = Access{Key: bytes.Clone(access.Key), Write: access.Write}
		}
		maxNestingDepth := 0
		if e.securityHardeningActivationHeight > 0 &&
			block.Header.Height >= e.securityHardeningActivationHeight {
			maxNestingDepth = MaxConsensusNestingDepth
		}
		result, executeErr := engine.executeWithNestingLimit(ctx, ExecutionRequest{
			ContractID: [32]byte(payload.ContractID),
			Code:       code,
			Entry:      payload.Entry,
			Input:      payload.Calldata,
			GasLimit:   payload.GasLimit,
			AccessList: accessList,
		}, maxNestingDepth)
		if executeErr != nil {
			if errors.Is(executeErr, ErrStateStoreFailure) ||
				errors.Is(executeErr, context.Canceled) ||
				errors.Is(executeErr, context.DeadlineExceeded) {
				return nil, transactionError(index, block.Header.Height, "execution", executeErr)
			}
			return nil, invalidTransactionError(index, block.Header.Height, "execution", executeErr)
		}

		metadataWrites := []Write{{Key: signerNonceKey(payload.Signer), Value: encodeNonce(payload.Nonce + 1)}}
		if payload.Action == core.AVMDeployContract {
			metadataWrites = append(metadataWrites, Write{Key: contractCodeKey(payload.ContractID), Value: bytes.Clone(payload.Code)})
		}
		txHash := tx.Hash()
		receipt := Receipt{
			TxHash:      txHash,
			ContractID:  payload.ContractID,
			GasUsed:     result.GasUsed,
			ReturnData:  bytes.Clone(result.ReturnData),
			StateWrites: result.StateWrites,
		}
		metadataWrites = append(metadataWrites, Write{Key: receiptKey(txHash), Value: encodeReceipt(receipt)})
		if err := overlay.Apply(metadataWrites); err != nil {
			return nil, transactionError(index, block.Header.Height, "stage metadata", err)
		}
		prepared.Receipts = append(prepared.Receipts, receipt)
	}

	prepared.Writes = overlay.Writes()
	prepared.WriteSetCommitment = hashWrites(prepared.Writes)
	return prepared, nil
}

func contractCodeKey(contractID crypto.Hash32) []byte {
	key := append([]byte{}, codePrefix...)
	return append(key, contractID[:]...)
}

func signerNonceKey(signer [32]byte) []byte {
	key := append([]byte{}, noncePrefix...)
	return append(key, signer[:]...)
}

func receiptKey(txHash crypto.Hash32) []byte {
	key := append([]byte{}, receiptPrefix...)
	return append(key, txHash[:]...)
}

func loadNonce(store Store, signer [32]byte) (uint64, error) {
	value, found, err := store.Get(signerNonceKey(signer))
	if err != nil || !found {
		return 0, err
	}
	if len(value) != 8 {
		return 0, fmt.Errorf("stored nonce has %d bytes, want 8", len(value))
	}
	return binary.LittleEndian.Uint64(value), nil
}

// SignerNonce returns the canonical next AVM nonce for signer. It is exported
// for mempool admission; consensus still rechecks the nonce during execution.
func SignerNonce(store Store, signer [32]byte) (uint64, error) {
	return loadNonce(store, signer)
}

// ValidateMempoolAdmission performs bounded checks against canonical AVM state.
// Consensus repeats all checks during block execution; this is only an early
// rejection layer to prevent known-invalid payloads from stalling a producer.
func ValidateMempoolAdmission(store Store, payload *core.AVMPayload) error {
	if store == nil || payload == nil {
		return fmt.Errorf("AVM store and payload are required")
	}
	var code []byte
	switch payload.Action {
	case core.AVMDeployContract:
		code = payload.Code
		if _, found, err := store.Get(contractCodeKey(payload.ContractID)); err != nil {
			return fmt.Errorf("contract lookup: %w", err)
		} else if found {
			return fmt.Errorf("contract already exists")
		}
	case core.AVMExecuteContract:
		var found bool
		var err error
		code, found, err = store.Get(contractCodeKey(payload.ContractID))
		if err != nil {
			return fmt.Errorf("load contract: %w", err)
		}
		if !found {
			return fmt.Errorf("contract not found")
		}
	default:
		return fmt.Errorf("unknown action %d", payload.Action)
	}
	// Bound compilation preflight for both submitted and previously stored code.
	// Replay/consensus keeps ValidateModule's historical rules.
	if _, err := validateModule(code, MaxAdmissionNestingDepth); err != nil {
		return fmt.Errorf("module admission: %w", err)
	}
	accessList := make([]Access, len(payload.AccessList))
	for i, access := range payload.AccessList {
		accessList[i] = Access{Key: bytes.Clone(access.Key), Write: access.Write}
	}
	engine := NewEngine(NewOverlayStore(store))
	defer closeRuntimeResource(context.Background(), engine, "replay engine", slog.Default())
	if _, err := engine.Execute(context.Background(), ExecutionRequest{
		ContractID: [32]byte(payload.ContractID),
		Code:       code,
		Entry:      payload.Entry,
		Input:      payload.Calldata,
		GasLimit:   payload.GasLimit,
		AccessList: accessList,
	}); err != nil {
		return fmt.Errorf("execution preflight: %w", err)
	}
	return nil
}

func encodeNonce(nonce uint64) []byte {
	var value [8]byte
	binary.LittleEndian.PutUint64(value[:], nonce)
	return value[:]
}

func encodeReceipt(receipt Receipt) []byte {
	var out bytes.Buffer
	out.Write(receipt.TxHash[:])
	out.Write(receipt.ContractID[:])
	var number [8]byte
	binary.LittleEndian.PutUint64(number[:], receipt.GasUsed)
	out.Write(number[:])
	// #nosec G115 -- Engine-produced receipt counts come from the nonnegative write-set length; not a user-supplied signed counter.
	binary.LittleEndian.PutUint64(number[:], uint64(receipt.StateWrites))
	out.Write(number[:])
	var length [4]byte
	// #nosec G115 -- The AVM output host function enforces MaxStateValue (64 KiB) before producing receipt return bytes.
	binary.LittleEndian.PutUint32(length[:], uint32(len(receipt.ReturnData)))
	out.Write(length[:])
	out.Write(receipt.ReturnData)
	return out.Bytes()
}

func hashWrites(writes []Write) crypto.Hash32 {
	parts := make([][]byte, 0, len(writes)*2+1)
	parts = append(parts, []byte("APRO/AVM/STATE-COMMITMENT/V1"))
	for _, write := range writes {
		var length [4]byte
		// #nosec G115 -- Accepted engine state keys are bounded by MaxStateKeySize (64 bytes).
		binary.LittleEndian.PutUint32(length[:], uint32(len(write.Key)))
		parts = append(parts, bytes.Clone(length[:]), bytes.Clone(write.Key))
		// #nosec G115 -- Accepted engine state values are bounded by MaxStateValue (64 KiB).
		binary.LittleEndian.PutUint32(length[:], uint32(len(write.Value)))
		parts = append(parts, bytes.Clone(length[:]), bytes.Clone(write.Value))
	}
	return crypto.HashBytes(parts...)
}
