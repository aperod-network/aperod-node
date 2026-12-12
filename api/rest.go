package api

// REST API handlers for Phase 2 (blocks 2.1.10-2.1.13).
// Routes:
//   GET  /api/v1/blocks                                — paginated block list
//   GET  /api/v1/blocks/{id}                           — block by height or hash
//   GET  /api/v1/transactions/{hash}                   — tx by hash
//   GET  /api/v1/address/{addr}/transactions           — incoming tx for address
//   GET  /api/v1/network/stats                         — network statistics
//   GET  /api/v1/validators                            — all registry validators + stake state
//   GET  /api/v1/validators/{pubkey}/unbonding         — partial-unbonding queue for one validator
//   POST /api/v1/admin/mint                            — admin-only: mint APRO to address
//   POST /api/v1/admin/partial-unstake                 — admin-only: apply partial stake withdrawal
//   POST /api/v1/admin/stake-deposit                   — admin-only: v2 UTXO-backed stake deposit

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/store"
)

// registerRESTRoutes adds all REST routes to the server mux.
func (s *Server) registerRESTRoutes() {
	s.mux.HandleFunc("/api/v1/blocks", s.restBlocks)
	s.mux.HandleFunc("/api/v1/blocks/", s.restBlockByIDOrTxs)
	s.mux.HandleFunc("/api/v1/transactions/", s.restTransaction)
	s.mux.HandleFunc("/api/v1/address/", s.restAddressTxs)
	s.mux.HandleFunc("/api/v1/scan/outputs", s.restScanOutputs)
	s.mux.HandleFunc("/api/v1/network/stats", s.restNetworkStats)
	s.mux.HandleFunc("/api/v1/chain/identity-evidence", s.restChainIdentityEvidence)
	s.mux.HandleFunc("/api/v1/network/mempool", s.restMempoolMetrics)
	s.mux.HandleFunc("/api/v1/mempool", s.restMempoolTransactions)
	s.mux.HandleFunc("/api/v1/fee-estimate", s.restFeeEstimate)
	s.mux.HandleFunc("/api/v1/validators", s.restValidators)
	s.mux.HandleFunc("/api/v1/validators/", s.restValidatorUnbonding)
	s.mux.HandleFunc("/api/v1/admin/mint", s.localOnly(s.requireAPIKey(s.restAdminMint)))
	s.mux.HandleFunc("/api/v1/admin/protocol-sales/status", s.localOnly(s.requireAPIKey(s.restSaleStatus)))
	s.mux.HandleFunc("/api/v1/admin/protocol-sales/readiness", s.localOnly(s.requireAPIKey(s.restSaleReadiness)))
	s.mux.HandleFunc("/api/v1/admin/protocol-sales/reserve", s.localOnly(s.requireAPIKey(s.restSaleReserve)))
	s.mux.HandleFunc("/api/v1/admin/protocol-sales/paid", s.localOnly(s.requireAPIKey(s.restSalePaid)))
	s.mux.HandleFunc("/api/v1/admin/protocol-sales/invoice", s.localOnly(s.requireAPIKey(s.restSaleInvoice)))
	s.mux.HandleFunc("/api/v1/admin/protocol-sales/receipt", s.localOnly(s.requireAPIKey(s.restSaleReceipt)))
	s.mux.HandleFunc("/api/v1/admin/protocol-sales/recover", s.localOnly(s.requireAPIKey(s.restSaleRecover)))
	s.mux.HandleFunc("/api/v1/admin/consensus-schedule", s.localOnly(s.requireAPIKey(s.restConsensusSchedule)))
	s.mux.HandleFunc("/api/v1/admin/partial-unstake", s.localOnly(s.requireAPIKey(s.restAdminPartialUnstake)))
	s.mux.HandleFunc("/api/v1/admin/full-unstake", s.localOnly(s.requireAPIKey(s.restAdminFullUnstake)))
	s.mux.HandleFunc("/api/v1/admin/stake-deposit", s.localOnly(s.requireAPIKey(s.restAdminStakeDeposit)))
	s.mux.HandleFunc("/api/v1/admin/utxo-audit", s.localOnly(s.requireAPIKey(s.restAdminUTXOAudit)))
	s.mux.HandleFunc("/api/v1/my-validator", s.restMyValidator)
	s.mux.HandleFunc("/api/v1/network/identity", s.restNetworkIdentity)
	s.mux.HandleFunc("/api/v1/network/bans", s.localOnly(s.requireMutationAPIKey(s.restNetworkBans)))
	s.mux.HandleFunc("/api/v1/network/bans/", s.localOnly(s.requireMutationAPIKey(s.restNetworkBanByAddr)))
	s.mux.HandleFunc("/api/v1/network/whitelist", s.localOnly(s.requireMutationAPIKey(s.restNetworkWhitelist)))
	s.mux.HandleFunc("/api/v1/network/whitelist/", s.localOnly(s.requireMutationAPIKey(s.restNetworkWhitelistByEntry)))
	s.mux.HandleFunc("/api/v1/network/allowed-peers", s.localOnly(s.requireMutationAPIKey(s.restNetworkAllowedPeers)))
	s.mux.HandleFunc("/api/v1/network/allowed-peers/", s.localOnly(s.requireMutationAPIKey(s.restNetworkAllowedPeerByFingerprint)))
	s.mux.HandleFunc("/api/v1/network/whitelist-exemptions", s.localOnly(s.restNetworkWhitelistExemptions))
	s.mux.HandleFunc("/api/v1/network/ban-events", s.localOnly(s.restNetworkBanEvents))
	s.mux.HandleFunc("/api/v1/network/stall-events", s.localOnly(s.restNetworkStallEvents))
	s.mux.HandleFunc("/api/v1/network/bootnode-warn-events", s.localOnly(s.restNetworkBootnodeWarnEvents))
	s.mux.HandleFunc("/api/v1/network/duplicate-identity-events", s.localOnly(s.restNetworkDuplicateIdentityEvents))
	s.mux.HandleFunc("/api/v1/network/p2p-config", s.localOnly(s.requireMutationAPIKey(s.restNetworkP2PConfig)))
	s.mux.HandleFunc("/api/v1/network/peers", s.localOnly(s.restNetworkPeers))
	s.mux.HandleFunc("/api/v1/utxos/decoys", s.restUTXODecoys)
	s.mux.HandleFunc("/api/v1/utxo/", s.restUTXO)
	s.mux.HandleFunc("/api/v1/wallet/snapshot", s.restWalletSnapshot)
	s.mux.HandleFunc("/api/v1/wallet/changes", s.restWalletChanges)
	s.mux.HandleFunc("/api/v1/keyimage/", s.restKeyImageIsSpent)
	s.mux.HandleFunc("/api/v1/stake", s.requireMutationAPIKey(s.restStakeBroadcast))
	s.mux.HandleFunc("/api/v1/status", s.restStatus)
	s.mux.HandleFunc("/api/v1/guardian-fund", s.restGuardianFund)
	s.mux.HandleFunc("/api/v1/lpod-pool", s.restLPoDPool)
	s.mux.HandleFunc("/api/v1/genesis-vesting", s.restGenesisVesting)
	s.mux.HandleFunc("/api/v1/lpod/positions", s.restLPoDPositions)
	s.mux.HandleFunc("/api/v1/lpod/wallet-outputs", s.restLPoDWalletOutputs)
	s.mux.HandleFunc("/api/v1/lpod/earnings-outputs", s.restLPoDEarningsOutputs)
	// Administrative/internal only: this audit may scan tens of thousands of
	// full block bodies and requires both loopback access and the configured API key.
	s.mux.HandleFunc("/api/v1/lpod/audit/daily", s.localOnly(s.requireAPIKey(s.restLPoDDailyJob)))
	s.mux.HandleFunc("/api/v1/wallet/key-images", s.restWalletKeyImages)
	s.mux.HandleFunc("/api/v1/wallet/history-transactions", s.restWalletHistoryTransactions)
	s.mux.HandleFunc("/api/v1/avm/status", s.restAVMStatus)
	s.mux.HandleFunc("/api/v1/avm/contracts/", s.restAVMContract)
	s.mux.HandleFunc("/api/v1/avm/receipts/", s.restAVMReceipt)
	s.mux.HandleFunc("/api/v1/avm/signers/", s.restAVMSigner)
	s.mux.HandleFunc("/api/v1/avm/query", s.restAVMQuery)
	s.mux.HandleFunc("/api/v1/avm/simulate", s.restAVMSimulate)
	s.mux.HandleFunc("/api/v1/avm/estimate-gas", s.restAVMEstimateGas)
	s.mux.HandleFunc("/api/v1/avm/transactions", s.restAVMTransaction)
	// Node-join workflow: export endpoints consumed by aperod-join.sh.
	s.mux.HandleFunc("/api/v1/snapshot/export", s.restSnapshotExport)
	s.mux.HandleFunc("/api/v1/chaindb/export", s.restChainDBExport)
}

// restGuardianFund reports the anchored one-off allocation. Status is derived
// only from the configured activation and the exact canonical transaction;
// configuration alone is never treated as proof of funding. Canonical block
// presence is not BFT-finality evidence, so it is reported separately until
// the endpoint is wired to consensus finality.
func (s *Server) restGuardianFund(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	height := s.guardianFundActivationHeight
	anchor := s.guardianFundChainAnchor
	response := map[string]interface{}{
		"state":                      "disabled",
		"version":                    core.GuardianFundVersion,
		"lock_id":                    fmt.Sprintf("%x", core.GuardianFundID[:]),
		"amount_napro":               strconv.FormatUint(core.GuardianFundNAPR, 10),
		"amount_apro":                uint64(1_000_000_000),
		"nominal_total_supply_napro": "1000000000000000000",
		"protocol_locked":            true,
		"lock_policy":                "consensus_locked_v1",
		"activation_height":          height,
		"chain_anchor":               nil,
		"funding_tx_hash":            nil,
		"output_index":               nil,
		"block_hash":                 nil,
		"confirmations":              nil,
	}
	if height == 0 || anchor == (crypto.Hash32{}) {
		writeJSON(w, http.StatusOK, response)
		return
	}
	response["chain_anchor"] = fmt.Sprintf("%x", anchor[:])
	genesis := s.chain.Genesis()
	if genesis == nil || genesis.Hash() != anchor {
		response["state"] = "invalid_configuration"
		writeJSON(w, http.StatusOK, response)
		return
	}
	tip := s.chain.Tip()
	if tip == nil || tip.Header.Height < height {
		response["state"] = "pending"
		writeJSON(w, http.StatusOK, response)
		return
	}
	block := s.chain.GetByHeight(height)
	var pruned *store.StoredBlock
	if block == nil && s.blockStore != nil {
		full, prunedBlock, _ := s.lookupBlockFromDisk(strconv.FormatUint(height, 10))
		block = full
		pruned = prunedBlock
	}
	// A pruned header plus an arbitrary UTXO record is not transaction
	// inclusion evidence. Without the canonical block body (or a future Merkle
	// proof API) funding cannot be reported as finalized.
	if block == nil && pruned != nil {
		response["state"] = "unverifiable"
		response["block_hash"] = fmt.Sprintf("%x", pruned.Hash[:])
		writeJSON(w, http.StatusOK, response)
		return
	}
	if block == nil || block.Header.Height != height {
		response["state"] = "missing"
		writeJSON(w, http.StatusOK, response)
		return
	}
	expectedIndex := 0
	if len(block.Txs) > 0 && block.Txs[0].IsCoinbase() {
		expectedIndex = 1
	}
	guardianCount := 0
	for i := range block.Txs {
		if block.Txs[i].IsGuardianFund() {
			guardianCount++
		}
	}
	if expectedIndex >= len(block.Txs) ||
		guardianCount != 1 ||
		!core.GuardianFundTxAt(&block.Txs[expectedIndex], anchor, height) {
		response["state"] = "missing"
		writeJSON(w, http.StatusOK, response)
		return
	}
	txHash := block.Txs[expectedIndex].Hash()
	blockHash := block.Hash()
	response["state"] = "canonical_detected"
	response["funding_tx_hash"] = fmt.Sprintf("%x", txHash[:])
	response["output_index"] = uint32(0)
	response["block_hash"] = fmt.Sprintf("%x", blockHash[:])
	response["confirmations"] = tip.Header.Height - height + 1
	writeJSON(w, http.StatusOK, response)
}

// ─── helpers ─────────────────────────────────────────────────────────────────

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	if err := writeJSONResponse(w, code, v); err != nil {
		// Headers or a body prefix may already have reached the client.
		// Never retry an effectful request or attempt a second response here.
		slog.Debug("write REST JSON response failed", "err", err)
	}
}

func writeJSONResponse(w http.ResponseWriter, code int, v interface{}) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	return json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func burnAmountString(tx *core.Transaction) string {
	_, amount, _ := txBurnResponseFields(tx)
	return amount
}

func burnAddressString(tx *core.Transaction) string {
	_, _, address := txBurnResponseFields(tx)
	return address
}

// pathSuffix extracts the path segment after prefix.
// e.g. pathSuffix("/api/v1/blocks/", "/api/v1/blocks/42") == "42".
func pathSuffix(prefix, path string) string {
	return strings.TrimPrefix(path, prefix)
}

// ─── GET /api/v1/blocks (2.1.10) ─────────────────────────────────────────────

func (s *Server) restBlocks(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}

	q := r.URL.Query()
	limit := 20
	offset := uint64(0)

	if l := q.Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 && n <= 100 {
			limit = n
		}
	}
	if o := q.Get("offset"); o != "" {
		if n, err := strconv.ParseUint(o, 10, 64); err == nil {
			offset = n
		}
	}

	tip := s.chain.Tip()
	if tip == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"blocks": []interface{}{}, "total": 0})
		return
	}
	total := tip.Header.Height + 1 // heights 0..tip

	// Return blocks from offset upward (most-recent-first when no offset given)
	if offset > tip.Header.Height {
		writeJSON(w, http.StatusOK, map[string]interface{}{"blocks": []interface{}{}, "total": total})
		return
	}
	startHeight := tip.Header.Height - offset
	if startHeight > uint64(1<<63-1) {
		writeJSON(w, http.StatusOK, map[string]interface{}{"blocks": []interface{}{}, "total": total})
		return
	}

	blocks := make([]interface{}, 0, limit)
	for h := startHeight; len(blocks) < limit; {
		b, pruned, lookupErr := s.restBlockAtHeight(h)
		if lookupErr != nil {
			writeJSONError(w, http.StatusServiceUnavailable, lookupErr.Error())
			return
		}
		if b != nil {
			response, err := s.restBlockToResponse(b)
			if err != nil {
				writeJSONError(w, http.StatusServiceUnavailable, err.Error())
				return
			}
			blocks = append(blocks, response)
		} else if pruned != nil {
			blocks = append(blocks, prunedBlockDetailResponse(pruned))
		}
		if h == 0 {
			break
		}
		h--
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"blocks": blocks,
		"total":  total,
		"limit":  limit,
		"offset": offset,
	})
}

func (s *Server) restBlockAtHeight(height uint64) (*core.Block, *store.StoredBlock, error) {
	block := s.chain.GetByHeight(height)
	if s.blockStore == nil {
		return block, nil, nil
	}
	if block != nil {
		if _, _, err := s.canonicalBlockID(block); err == nil {
			return block, nil, nil
		}
	}

	fullBlock, prunedBlock, err := s.lookupBlockFromDisk(strconv.FormatUint(height, 10))
	if err != nil {
		return nil, nil, err
	}
	if fullBlock != nil {
		if _, _, err := s.canonicalBlockID(fullBlock); err != nil {
			return nil, nil, err
		}
		return fullBlock, nil, nil
	}
	if prunedBlock != nil {
		if _, err := s.canonicalPrunedBlockID(prunedBlock); err != nil {
			return nil, nil, err
		}
		return nil, prunedBlock, nil
	}
	if block != nil {
		return nil, nil, fmt.Errorf("in-memory block at height %d differs from the canonical index and no canonical body is available", height)
	}
	return nil, nil, nil
}

func (s *Server) restBlockToResponse(block *core.Block) (BlockResponse, error) {
	response, err := blockToResponse(block, s.avmGasBurnActivationHeight)
	if err != nil {
		return BlockResponse{}, err
	}
	canonicalHash, _, err := s.canonicalBlockID(block)
	if err != nil {
		return BlockResponse{}, err
	}
	response.Hash = fmt.Sprintf("%x", canonicalHash[:])
	return response, nil
}

// ─── GET /api/v1/blocks/{id} and /api/v1/blocks/{id}/transactions ────────────

// restBlockByIDOrTxs dispatches:
//
//	GET /api/v1/blocks/{id}              → block detail
//	GET /api/v1/blocks/{id}/transactions → transactions in block
//	GET /api/v1/blocks/{id}/outputs      → all outputs (one_time_pub_hex) for the explorer indexer
func (s *Server) restBlockByIDOrTxs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	tail := pathSuffix("/api/v1/blocks/", r.URL.Path)
	if tail == "" {
		s.restBlocks(w, r)
		return
	}

	// Check for /outputs suffix — used by the standalone explorer indexer to
	// populate address_txs.  Returns one record per output, keyed by
	// one_time_pub_hex, so the indexer can build the address→tx mapping
	// without requiring a view key.  Pruned blocks return an empty list
	// (outputs are stripped by the pruner) rather than 404.
	const outputsSuffix = "/outputs"
	if strings.HasSuffix(tail, outputsSuffix) {
		id := strings.TrimSuffix(tail, outputsSuffix)
		if b := s.lookupBlockMem(id); b != nil {
			s.writeBlockOutputs(w, b)
			return
		}
		if !isValidBlockID(id) {
			writeJSONError(w, http.StatusBadRequest, "id must be a height (integer) or 64-hex-char hash")
			return
		}
		if s.blockStore != nil {
			fullBlock, _, err := s.lookupBlockFromDisk(id)
			if err != nil {
				writeJSONError(w, http.StatusServiceUnavailable, err.Error())
				return
			}
			if fullBlock != nil {
				s.writeBlockOutputs(w, fullBlock)
				return
			}
		}
		writeJSONError(w, http.StatusNotFound, "block not found")
		return
	}

	// Check for /transactions suffix
	const txsSuffix = "/transactions"
	if strings.HasSuffix(tail, txsSuffix) {
		id := strings.TrimSuffix(tail, txsSuffix)
		// Try in-memory chain first (O(1), covers the recent window).
		if b := s.lookupBlockMem(id); b != nil {
			s.writeBlockTransactions(w, b)
			return
		}
		// Validate ID syntax: reject before hitting disk to give 400 not 404.
		if !isValidBlockID(id) {
			writeJSONError(w, http.StatusBadRequest, "id must be a height (integer) or 64-hex-char hash")
			return
		}
		// Fall back to the on-disk store for old or pruned blocks.
		if s.blockStore != nil {
			fullBlock, prunedBlock, err := s.lookupBlockFromDisk(id)
			if err != nil {
				writeJSONError(w, http.StatusServiceUnavailable, err.Error())
				return
			}
			if fullBlock != nil {
				s.writeBlockTransactions(w, fullBlock)
				return
			}
			if prunedBlock != nil {
				s.writePrunedBlockTransactions(w, prunedBlock)
				return
			}
		}
		writeJSONError(w, http.StatusNotFound, "block not found")
		return
	}

	// Block detail endpoint
	if b := s.lookupBlockMem(tail); b != nil {
		response, err := s.restBlockToResponse(b)
		if err != nil {
			writeJSONError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, response)
		return
	}
	// Validate ID syntax before disk fallback.
	if !isValidBlockID(tail) {
		writeJSONError(w, http.StatusBadRequest, "id must be a height (integer) or 64-hex-char hash")
		return
	}
	// Fall back to disk for old / pruned blocks.
	if s.blockStore != nil {
		fullBlock, prunedBlock, err := s.lookupBlockFromDisk(tail)
		if err != nil {
			writeJSONError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		if fullBlock != nil {
			response, err := s.restBlockToResponse(fullBlock)
			if err != nil {
				writeJSONError(w, http.StatusServiceUnavailable, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, response)
			return
		}
		if prunedBlock != nil {
			writeJSON(w, http.StatusOK, prunedBlockDetailResponse(prunedBlock))
			return
		}
	}
	writeJSONError(w, http.StatusNotFound, "block not found")
}

// isValidBlockID returns true when id is either a decimal height or a
// 64-character lowercase hex block hash (32 bytes).
func isValidBlockID(id string) bool {
	if _, err := strconv.ParseUint(id, 10, 64); err == nil {
		return true
	}
	raw, err := hex.DecodeString(id)
	return err == nil && len(raw) == 32
}

// lookupBlockMem returns the block from the in-memory sliding window, or nil.
func (s *Server) lookupBlockMem(id string) *core.Block {
	if height, err := strconv.ParseUint(id, 10, 64); err == nil {
		block := s.chain.GetByHeight(height)
		if block != nil && s.blockStore != nil {
			if _, _, err := s.canonicalBlockID(block); err != nil {
				return nil
			}
		}
		return block
	}
	raw, err := hex.DecodeString(id)
	if err != nil || len(raw) != 32 {
		return nil
	}
	var hash crypto.Hash32
	copy(hash[:], raw)
	block := s.chain.GetByHash(hash)
	if block != nil && s.blockStore != nil {
		canonicalHash, _, err := s.canonicalBlockID(block)
		if err != nil || canonicalHash != hash {
			return nil
		}
	}
	return block
}

// lookupBlockFromDisk reads a block from LevelDB by height or hash string.
// It handles both storage formats:
//
//   - core.Block JSON: written by the node via json.Marshal(b) / PutRawBlock.
//     Identified by the top-level "Header" key (Go's default field name).
//
//   - StoredBlock JSON: written by the pruner via PutBlock after TxData is
//     stripped.  Identified by the "tx_count" key (json struct tag).
//
// Returns (fullBlock, nil, nil) for the native format, (nil, prunedBlock, nil)
// for the pruned format, or (nil, nil, nil) if not found / unrecognized.
func (s *Server) lookupBlockFromDisk(id string) (*core.Block, *store.StoredBlock, error) {
	var rawBytes []byte
	var ioErr error

	if height, err := strconv.ParseUint(id, 10, 64); err == nil {
		rawBytes, ioErr = s.blockStore.GetRawBlockByHeight(height)
	} else {
		rawSlice, hexErr := hex.DecodeString(id)
		if hexErr != nil || len(rawSlice) != 32 {
			return nil, nil, fmt.Errorf("invalid id")
		}
		var h crypto.Hash32
		copy(h[:], rawSlice)
		rawBytes, ioErr = s.blockStore.GetRawBlock(h)
	}

	if ioErr != nil || len(rawBytes) == 0 {
		return nil, nil, ioErr
	}

	// Probe the top-level JSON to determine which format was stored.
	// core.Block is marshaled with Go default field names ("Header", "Txs").
	// StoredBlock uses json struct tags ("tx_count", "tx_data", etc.).
	var probe struct {
		Header  *json.RawMessage `json:"Header"`   // present in core.Block JSON
		TxCount *int             `json:"tx_count"` // present in StoredBlock JSON
	}
	if err := json.Unmarshal(rawBytes, &probe); err != nil {
		return nil, nil, nil // unrecognized format — treat as not found
	}

	if probe.Header != nil {
		// Native core.Block format.
		var b core.Block
		if err := json.Unmarshal(rawBytes, &b); err != nil {
			return nil, nil, nil
		}
		canonicalHash, found, err := s.canonicalBlockID(&b)
		if err != nil {
			return nil, nil, err
		}
		if !found {
			return nil, nil, nil
		}
		if _, heightErr := strconv.ParseUint(id, 10, 64); heightErr != nil {
			rawID, decodeErr := hex.DecodeString(id)
			if decodeErr != nil || len(rawID) != len(canonicalHash) || !bytes.Equal(rawID, canonicalHash[:]) {
				return nil, nil, nil
			}
		}
		return &b, nil, nil
	}

	if probe.TxCount != nil {
		// Pruned StoredBlock format written by prune.go.
		var sb store.StoredBlock
		if err := json.Unmarshal(rawBytes, &sb); err != nil {
			return nil, nil, nil
		}
		canonicalHash, err := s.canonicalPrunedBlockID(&sb)
		if err != nil {
			return nil, nil, err
		}
		if _, heightErr := strconv.ParseUint(id, 10, 64); heightErr != nil {
			rawID, decodeErr := hex.DecodeString(id)
			if decodeErr != nil || len(rawID) != len(canonicalHash) || !bytes.Equal(rawID, canonicalHash[:]) {
				return nil, nil, nil
			}
		}
		return nil, &sb, nil
	}

	return nil, nil, nil
}

// writePrunedBlockTransactions returns the transactions endpoint response for a
// block whose TxData was stripped by the pruner.  pruned:true signals to the
// explorer that it should show an "archived" notice rather than "no txs".
func (s *Server) writePrunedBlockTransactions(w http.ResponseWriter, sb *store.StoredBlock) {
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"block_hash":   fmt.Sprintf("%x", sb.Hash[:]),
		"block_height": sb.Height,
		"tx_count":     sb.TxCount,
		"transactions": []interface{}{},
		"pruned":       true,
	})
}

// prunedBlockDetailResponse builds a block-detail response from a pruned
// StoredBlock.  Fields not preserved by the pruner (validator_pub, merkle_root,
// oracle_price) are empty/zero; pruned:true is always set.
func prunedBlockDetailResponse(sb *store.StoredBlock) map[string]interface{} {
	return map[string]interface{}{
		"hash":                      fmt.Sprintf("%x", sb.Hash[:]),
		"height":                    sb.Height,
		"prev_hash":                 fmt.Sprintf("%x", sb.PrevHash[:]),
		"timestamp":                 time.Unix(0, sb.Timestamp).UTC().Format(time.RFC3339),
		"round":                     sb.Round,
		"tx_count":                  sb.TxCount,
		"validator_pub":             "",
		"merkle_root":               "",
		"size":                      0,
		"oracle_price":              0,
		"fees_burned_napro":         nil,
		"protocol_fee_burned_napro": nil,
		"intentional_burn_napro":    nil,
		"avm_gas_burned_napro":      nil,
		"burn_evidence_status":      "unavailable: block transactions pruned",
		"pruned":                    true,
	}
}

// BlockTxItem is one transaction summary inside a block.
type BlockTxItem struct {
	Hash        string `json:"hash"`
	TxIndex     int    `json:"tx_index"`
	IsCoinbase  bool   `json:"is_coinbase"`
	Inputs      int    `json:"inputs"`
	Outputs     int    `json:"outputs"`
	Fee         uint64 `json:"fee"`
	Size        int    `json:"size"`
	IsBurn      bool   `json:"is_burn"`
	BurnedNAPRO string `json:"burned_napro"`
	BurnAddress string `json:"burn_address"`
}

// writeBlockTransactions writes the transactions of a block as JSON.
func (s *Server) writeBlockTransactions(w http.ResponseWriter, b *core.Block) {
	blockHash, _, err := s.canonicalBlockID(b)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	txs := make([]BlockTxItem, 0, len(b.Txs))
	for i, tx := range b.Txs {
		h := tx.Hash()
		txs = append(txs, BlockTxItem{
			Hash:        fmt.Sprintf("%x", h[:]),
			TxIndex:     i,
			IsCoinbase:  i == 0 && tx.IsCoinbase(),
			Inputs:      len(tx.Inputs),
			Outputs:     len(tx.Outputs),
			Fee:         tx.Fee,
			Size:        tx.Size(),
			IsBurn:      tx.IsBurnTx(),
			BurnedNAPRO: burnAmountString(&tx),
			BurnAddress: burnAddressString(&tx),
		})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"block_hash":   fmt.Sprintf("%x", blockHash[:]),
		"block_height": b.Header.Height,
		"tx_count":     len(txs),
		"transactions": txs,
	})
}

// BlockOutputItem is one transaction output entry returned by the /outputs endpoint.
// one_time_pub_hex is the canonical output identifier used by the explorer indexer
// to populate the address_txs table — it uniquely identifies the output recipient
// without requiring a view-key scan.
type BlockOutputItem struct {
	TxHash          string `json:"tx_hash"`
	TxIndex         int    `json:"tx_index"`
	OutputIndex     int    `json:"output_index"`
	OneTimePubHex   string `json:"one_time_pub_hex"`
	AmountCommitHex string `json:"amount_commit_hex"`
	IsCoinbase      bool   `json:"is_coinbase"`
}

// writeBlockOutputs writes all outputs of a block as JSON for the explorer indexer.
// Each output is identified by its one_time_pub_hex.  Pruned blocks (nil Txs) return
// an empty list with pruned:true so the indexer can skip them gracefully.
func (s *Server) writeBlockOutputs(w http.ResponseWriter, b *core.Block) {
	bHash, _, err := s.canonicalBlockID(b)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	items := make([]BlockOutputItem, 0)
	for i, tx := range b.Txs {
		txH := tx.Hash()
		txHashHex := fmt.Sprintf("%x", txH[:])
		isCoinbase := i == 0 && tx.IsCoinbase()
		for j, out := range tx.Outputs {
			items = append(items, BlockOutputItem{
				TxHash:          txHashHex,
				TxIndex:         i,
				OutputIndex:     j,
				OneTimePubHex:   fmt.Sprintf("%x", out.OneTimePub[:]),
				AmountCommitHex: fmt.Sprintf("%x", out.AmountCommit[:]),
				IsCoinbase:      isCoinbase,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"block_hash":   fmt.Sprintf("%x", bHash[:]),
		"block_height": b.Header.Height,
		"output_count": len(items),
		"outputs":      items,
	})
}

// ─── GET /api/v1/transactions/{hash} (2.1.11) ────────────────────────────────

func (s *Server) restTransaction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	hashStr := pathSuffix("/api/v1/transactions/", r.URL.Path)
	raw, err := hex.DecodeString(hashStr)
	if err != nil || len(raw) != 32 {
		writeJSONError(w, http.StatusBadRequest, "invalid hash: must be 64 hex chars")
		return
	}
	var hash crypto.Hash32
	copy(hash[:], raw)

	tx, loc, ok := s.chain.GetTransaction(hash)
	if ok {
		bHash, _, err := s.canonicalBlockID(loc.Block)
		if err != nil {
			writeJSONError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, TxResponse{
			Hash:        hashStr,
			BlockHash:   fmt.Sprintf("%x", bHash[:]),
			BlockHeight: loc.Block.Header.Height,
			TxIndex:     loc.TxIndex,
			IsCoinbase:  loc.TxIndex == 0 && tx.IsCoinbase(),
			Inputs:      len(tx.Inputs),
			Outputs:     len(tx.Outputs),
			Fee:         tx.Fee,
			Size:        tx.Size(),
			Version:     uint8(tx.Version),
			IsBurn:      tx.IsBurnTx(),
			BurnedNAPRO: burnAmountString(&tx),
			BurnAddress: burnAddressString(&tx),
		})
		return
	}

	// Check mempool
	if mp, found := s.mempool.Get(hash); found {
		writeJSON(w, http.StatusOK, TxResponse{
			Hash:        hashStr,
			IsCoinbase:  mp.IsCoinbase(),
			Inputs:      len(mp.Inputs),
			Outputs:     len(mp.Outputs),
			Fee:         mp.Fee,
			Size:        mp.Size(),
			Version:     uint8(mp.Version),
			Pending:     true,
			IsBurn:      mp.IsBurnTx(),
			BurnedNAPRO: burnAmountString(&mp),
			BurnAddress: burnAddressString(&mp),
		})
		return
	}

	// Disk fallback: the tx may be in an older block evicted from the
	// in-memory sliding window.  Check the persisted tx-location index.
	diskTx, diskLoc, found, diskErr := s.getTransactionFromDisk(hash)
	if diskErr != nil {
		if errors.Is(diskErr, errDiskTxIndexMismatch) {
			writeJSONError(w, http.StatusInternalServerError, "transaction index inconsistent with canonical block")
		} else {
			writeJSONError(w, http.StatusInternalServerError, "transaction lookup failed")
		}
		return
	}
	if found {
		bHash, _, err := s.canonicalBlockID(diskLoc.Block)
		if err != nil {
			writeJSONError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, TxResponse{
			Hash:        hashStr,
			BlockHash:   fmt.Sprintf("%x", bHash[:]),
			BlockHeight: diskLoc.Block.Header.Height,
			TxIndex:     diskLoc.TxIndex,
			IsCoinbase:  diskLoc.TxIndex == 0 && diskTx.IsCoinbase(),
			Inputs:      len(diskTx.Inputs),
			Outputs:     len(diskTx.Outputs),
			Fee:         diskTx.Fee,
			Size:        diskTx.Size(),
			Version:     uint8(diskTx.Version),
			IsBurn:      diskTx.IsBurnTx(),
			BurnedNAPRO: burnAmountString(&diskTx),
			BurnAddress: burnAddressString(&diskTx),
		})
		return
	}

	writeJSONError(w, http.StatusNotFound, "transaction not found")
}

// ─── GET /api/v1/address/{addr}/transactions (2.1.12) ────────────────────────

// AddressTx is a simplified tx record for address history.
type AddressTx struct {
	TxHash      string `json:"tx_hash"`
	BlockHeight uint64 `json:"block_height"`
	TxIndex     int    `json:"tx_index"`
	OutputIndex int    `json:"output_index"`
	IsCoinbase  bool   `json:"is_coinbase"`
}

// AddressUTXO is a single unspent output returned by the address UTXO listing endpoint.
type AddressUTXO struct {
	TxHash          string `json:"tx_hash"`
	OutIdx          uint32 `json:"out_idx"`
	AmountCommitHex string `json:"amount_commit_hex"`
	EncAmountHex    string `json:"enc_amount_hex"`
	BlockHeight     uint64 `json:"block_height"`
	// AmountNapr is the decrypted output amount in nAPRO. Populated only when
	// the request supplies a view key in the X-View-Key header.
	AmountNapr *uint64 `json:"amount_napr,string"`
	// IsCoinbase is true when this UTXO belongs to a per-block validator
	// reward (coinbase) transaction.  Wallet history displays must filter
	// these out so +0 APRO block-reward entries never pollute user history.
	IsCoinbase bool `json:"is_coinbase"`
}

// restAddressUTXOs handles GET /api/v1/address/{addr}/utxos.
//
// Without a view key: returns transparent / mint outputs (OneTimePub matches
// spend pub directly) with amount_napr=null.
//
// With an explicit X-View-Key header: also discovers stealth outputs via
// ECDH scan and sets amount_napr for them.
//
// Note on transparent/mint outputs: BuildMintTx leaves TxPubKey and EncAmount
// as zero — there is no ECDH shared secret to derive, so amount_napr remains
// null for those even when a view key is present.  Only stealth outputs
// (TxPubKey = r·G, EncAmount = encrypted via Hs) are decrypted on the fly.
func (s *Server) restAddressUTXOs(w http.ResponseWriter, r *http.Request, addrStr string) {
	addr := crypto.Address(addrStr)
	if err := crypto.Validate(addr); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid address: "+err.Error())
		return
	}

	_, spendPub, _, decErr := crypto.DecodeAddress(addr)
	if decErr != nil {
		writeJSONError(w, http.StatusBadRequest, "cannot decode address")
		return
	}

	// Resolve view key: X-View-Key header is the only accepted source. Never
	// use a node-configured key here: this endpoint is unauthenticated, so a
	// configured key would disclose wallet ownership and amounts to any caller.
	// The view_key_hex query parameter was removed (F5 security fix) because
	// query parameters are logged by reverse proxies, access logs, and browser
	// history, leaking the private view scalar to anyone with log access.
	viewKeyHex := r.Header.Get("X-View-Key")
	requestViewKey := viewKeyHex != ""

	var viewPriv *crypto.Scalar32
	var viewKey []byte
	if viewKeyHex != "" {
		if requestViewKey && len(viewKeyHex) != 64 {
			writeJSONError(w, http.StatusBadRequest, "X-View-Key must be exactly 32 bytes of hex")
			return
		}
		raw, hexErr := hex.DecodeString(viewKeyHex)
		if requestViewKey && (hexErr != nil || len(raw) != 32) {
			writeJSONError(w, http.StatusBadRequest, "X-View-Key must be exactly 32 bytes of hex")
			return
		}
		if hexErr == nil && len(raw) == 32 {
			var vk crypto.Scalar32
			copy(vk[:], raw)
			viewPriv = &vk
			viewKey = raw
		}
	}

	// Short-TTL response cache: restAddressUTXOs scans the entire UTXO set
	// with Ed25519 point ops per entry (O(n), pins CPU for 20-30 s).
	// The mint-UTXO monitor calls this every 5 min for each admin-mint address.
	// A 90-second TTL lets the first call in each window do the scan;
	// all subsequent calls within that window are served from cache in <1 ms.
	// Keep only a digest in the cache key so the cache does not retain the
	// caller's private view key for the entry lifetime.
	cacheKey := addrStr
	if len(viewKey) == 32 {
		viewKeyDigest := sha256.Sum256(viewKey)
		cacheKey += "|" + hex.EncodeToString(viewKeyDigest[:])
	}
	if body, ok := s.utxoAddrCache.load(cacheKey, time.Now()); ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
		return
	}

	// F10 security fix: cap the number of UTXOs scanned to prevent a
	// single request from saturating the node's CPU and memory.
	// 200 000 UTXOs ≈ 200 MB; chains with more active UTXOs should use
	// the paginated archive API instead of the live UTXO endpoint.
	const maxUTXOScan = 200_000
	all := s.utxos.All()
	scanLimited := len(all) > maxUTXOScan
	if scanLimited {
		all = all[:maxUTXOScan]
		s.log.Warn("restAddressUTXOs: UTXO set exceeds scan cap; returning partial results",
			"cap", maxUTXOScan, "total", len(s.utxos.All()))
	}
	results := make([]AddressUTXO, 0)
	seen := make(map[string]bool) // dedup by "txhash:outidx"

	for _, u := range all {
		var hsScalar *crypto.Scalar32

		// Transparent match: OneTimePub == spendPub (direct payment / old-style).
		// Not coinbase — direct spend-pub payments are normal transfers.
		match := u.OneTimePub == spendPub
		isCoinbase := false

		// Mint match: OneTimePub == spendPub + height*G (coinbase reward outputs).
		// These ARE coinbase — per-block validator block rewards use this key form.
		if !match {
			if heightPub, hErr := crypto.ScalarMulBase(crypto.ScalarFromUint64(u.BlockHeight)); hErr == nil {
				if mintPub, aErr := crypto.AddPoints(spendPub, heightPub); aErr == nil {
					if u.OneTimePub == mintPub {
						match = true
						isCoinbase = true
					}
				}
			}
		}

		// Stealth match: ECDH scan using the view key.
		// ScanForOutput returns the Hs scalar when the output belongs to us;
		// nil when it doesn't.  Stealth outputs are never coinbase.
		if viewPriv != nil {
			hs, _ := crypto.ScanForOutput(*viewPriv, spendPub, u.TxPubKey, u.OneTimePub)
			if hs != nil {
				match = true
				hsScalar = hs
				// isCoinbase stays false — ECDH stealth transfers are not coinbase
			}
		}

		if !match {
			continue
		}

		key := fmt.Sprintf("%x:%d", u.TxHash[:], u.OutputIndex)
		if seen[key] {
			continue
		}
		seen[key] = true

		var amountNapr *uint64
		if hsScalar != nil {
			amt := core.DecryptAmount(u.EncAmount, hsScalar)
			amountNapr = &amt
		}

		results = append(results, AddressUTXO{
			TxHash:          fmt.Sprintf("%x", u.TxHash[:]),
			OutIdx:          u.OutputIndex,
			AmountCommitHex: fmt.Sprintf("%x", u.AmountCommit[:]),
			EncAmountHex:    fmt.Sprintf("%x", u.EncAmount[:]),
			BlockHeight:     u.BlockHeight,
			AmountNapr:      amountNapr,
			IsCoinbase:      isCoinbase,
		})
	}

	note := "transparent outputs only; stealth outputs require view-key scanning"
	if viewPriv != nil {
		note = "includes stealth outputs discovered via view-key ECDH scan; amount_napr decoded inline for stealth outputs (transparent/mint outputs have null amount_napr)"
	}

	// Store result in cache before writing response.
	respPayload := map[string]interface{}{
		"address":      addrStr,
		"utxos":        results,
		"note":         note,
		"scan_limited": scanLimited, // true when UTXO set exceeds maxUTXOScan
	}
	if body, marshalErr := json.Marshal(respPayload); marshalErr == nil {
		now := time.Now()
		s.utxoAddrCache.store(cacheKey, &utxoCacheEntry{
			body:      body,
			expiresAt: now.Add(utxoCacheTTL),
		}, now)
	}
	writeJSON(w, http.StatusOK, respPayload)
}

func (s *Server) restAddressTxs(w http.ResponseWriter, r *http.Request) {
	// Path: /api/v1/address/{addr}/transactions
	//        /api/v1/address/{addr}/utxos        (GET)
	//        /api/v1/address/{addr}/scan         (POST — view key in request body)
	tail := pathSuffix("/api/v1/address/", r.URL.Path)
	parts := strings.SplitN(tail, "/", 2)
	addrStr := parts[0]
	subpath := ""
	if len(parts) >= 2 {
		subpath = strings.TrimRight(parts[1], "/")
	}

	// Dispatch sub-paths first so they can accept their own HTTP methods.
	if subpath == "utxos" {
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
			return
		}
		s.restAddressUTXOs(w, r, addrStr)
		return
	}
	if subpath == "scan" {
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "POST only")
			return
		}
		s.restAddressScan(w, r, addrStr)
		return
	}
	if subpath != "transactions" {
		writeJSONError(w, http.StatusNotFound, "unknown address endpoint")
		return
	}

	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}

	addr := crypto.Address(addrStr)
	if err := crypto.Validate(addr); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid address: "+err.Error())
		return
	}

	// Decode spend pub from address for output matching
	_, spendPub, _, decErr := crypto.DecodeAddress(addr)
	if decErr != nil {
		writeJSONError(w, http.StatusBadRequest, "cannot decode address")
		return
	}
	s.restAddressTransactionsPage(w, r, addrStr, spendPub)
}

// ─── POST /api/v1/address/{addr}/scan ────────────────────────────────────────
//
// View-key-assisted stealth scan: accepts the view key in the POST body (not the
// URL) so it is protected from server/proxy access-log exposure.  Returns the
// same UTXO shape as the /utxos endpoint plus amount_napr decoded for stealth
// outputs.  Treat this as an opt-in privacy trade-off: the view key is sent to
// the server but is NOT sufficient to spend funds (only the spend key can do that).

type scanRequest struct {
	ViewKeyHex string `json:"view_key_hex"`
}

func (s *Server) restAddressScan(w http.ResponseWriter, r *http.Request, addrStr string) {
	var req scanRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		writeJSONError(w, http.StatusBadRequest, "request must contain one JSON object")
		return
	}
	if len(req.ViewKeyHex) != 64 {
		writeJSONError(w, http.StatusBadRequest, "view_key_hex must be a 32-byte hexadecimal value")
		return
	}
	if _, err := hex.DecodeString(req.ViewKeyHex); err != nil {
		writeJSONError(w, http.StatusBadRequest, "view_key_hex must be a 32-byte hexadecimal value")
		return
	}
	// Pass the view key via X-View-Key header (not query string — query params
	// are logged by reverse proxies; F-046 security fix).  Clone the request
	// to avoid mutating shared state under concurrent calls.
	r2 := r.Clone(r.Context())
	r2.Method = http.MethodGet
	r2.Header.Set("X-View-Key", req.ViewKeyHex)
	s.restAddressUTXOs(w, r2, addrStr)
}

// ─── GET /api/v1/scan/outputs ────────────────────────────────────────────────
//
// Returns raw transaction outputs from recent blocks, including all fields
// needed for a client-side stealth scan (one_time_pub_hex, tx_pub_key_hex,
// enc_amount_hex).  The view key never leaves the client — callers iterate the
// returned outputs and call checkStealthOutput() locally.
//
// Query params:
//   from_height  (uint64, default 0)  — inclusive start block height
//   limit        (int, default 50, max 200) — max number of outputs to return
//
// Response:
//   { "outputs": [...], "from_height": N, "next_height": M, "tip_height": T }

// ScanOutput contains public output fields needed for client-side wallet scanning.
type ScanOutput struct {
	TxHash          string                `json:"tx_hash"`
	OutIdx          int                   `json:"out_idx"`
	TxVersion       uint8                 `json:"tx_version"`
	BlockHeight     uint64                `json:"block_height"`
	OneTimePubHex   string                `json:"one_time_pub_hex"`
	TxPubKeyHex     string                `json:"tx_pub_key_hex"`
	AmountCommitHex string                `json:"amount_commit_hex"`
	EncAmountHex    string                `json:"enc_amount_hex"`
	AmountBinding   *crypto.AmountBinding `json:"amount_binding,omitempty"`
	// IsCoinbase is true when this output belongs to the first (coinbase)
	// transaction in its block.  Wallet clients must filter these out so
	// per-block validator rewards do not appear in user history.
	IsCoinbase bool `json:"is_coinbase"`
}

func (s *Server) restScanOutputs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}

	tip := s.chain.Tip()
	if tip == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"outputs":     []ScanOutput{},
			"from_height": 0,
			"next_height": 0,
			"tip_height":  0,
			"note":        "scan outputs locally with your view key; view key stays on device",
		})
		return
	}
	tipHeight := tip.Header.Height

	q := r.URL.Query()
	fromHeight := uint64(0)
	if fh := q.Get("from_height"); fh != "" {
		if n, err := strconv.ParseUint(fh, 10, 64); err == nil {
			fromHeight = n
		}
	}
	limit := 50
	if l := q.Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 && n <= 200 {
			limit = n
		}
	}
	skipCoinbase := q.Get("skip_coinbase") == "true"

	outputs := make([]ScanOutput, 0, limit)
	nextHeight := fromHeight
	for h := fromHeight; h <= tipHeight && len(outputs) < limit; h++ {
		b := s.chain.GetByHeight(h)
		if b == nil {
			nextHeight = h + 1
			continue
		}
		for txIdx, tx := range b.Txs {
			// The first transaction in a block is the coinbase (block reward).
			// Wallet clients must filter these so per-block validator rewards
			// do not appear as +0 APRO entries in user history.
			isCoinbase := txIdx == 0 && tx.IsCoinbase()
			if skipCoinbase && isCoinbase {
				continue
			}
			hash := tx.Hash()
			hashHex := fmt.Sprintf("%x", hash[:])
			for j, out := range tx.Outputs {
				if len(outputs) >= limit {
					break
				}
				outputs = append(outputs, ScanOutput{
					TxHash:          hashHex,
					OutIdx:          j,
					TxVersion:       uint8(tx.Version),
					BlockHeight:     h,
					OneTimePubHex:   fmt.Sprintf("%x", out.OneTimePub[:]),
					TxPubKeyHex:     fmt.Sprintf("%x", out.TxPubKey[:]),
					AmountCommitHex: fmt.Sprintf("%x", out.AmountCommit[:]),
					EncAmountHex:    fmt.Sprintf("%x", out.EncAmount[:]),
					AmountBinding:   out.AmountBinding,
					IsCoinbase:      isCoinbase,
				})
			}
		}
		nextHeight = h + 1
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"outputs":     outputs,
		"from_height": fromHeight,
		"next_height": nextHeight,
		"tip_height":  tipHeight,
		"note":        "scan these outputs locally with your view key; the view key never leaves your device",
	})
}

// ─── GET /api/v1/network/bans ─────────────────────────────────────────────────
//
// Returns all currently active P2P bans.  Requires the ban-list function to be
// wired via SetBanListFunc; returns 503 when the P2P layer is not running.
//
// DELETE /api/v1/network/bans/:addr
//
// Lifts the ban for addr. Returns 404 when no active ban exists for that addr.

// banAddRequest is the JSON body for POST /api/v1/network/bans.
type banAddRequest struct {
	Addr            string `json:"addr"`             // IP or IP:port
	Reason          string `json:"reason"`           // human-readable reason
	DurationMinutes int    `json:"duration_minutes"` // 0 → permanent ban (~100 years); negative → default 60 minutes
}

func (s *Server) restNetworkBans(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if s.banListFn == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "P2P layer not running")
			return
		}
		bans := s.banListFn()
		if bans == nil {
			bans = []BanEntry{}
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"bans": bans})

	case http.MethodPost:
		if s.banAddFn == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "P2P layer not running")
			return
		}
		var req banAddRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
		if req.Addr == "" {
			writeJSONError(w, http.StatusBadRequest, "addr is required")
			return
		}
		permanent := req.DurationMinutes == 0
		if req.DurationMinutes < 0 {
			req.DurationMinutes = 60
		}
		var d time.Duration
		if permanent {
			d = 100 * 365 * 24 * time.Hour // ~100 years sentinel for permanent bans
		} else {
			d = time.Duration(req.DurationMinutes) * time.Minute
		}
		s.banAddFn(req.Addr, req.Reason, d)
		expiresAt := time.Now().Add(d).UTC()
		writeJSON(w, http.StatusCreated, map[string]interface{}{
			"message":    "ban added",
			"addr":       req.Addr,
			"reason":     req.Reason,
			"expires_at": expiresAt,
			"permanent":  permanent,
		})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) restNetworkBanByAddr(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.banLiftFn == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "P2P layer not running")
		return
	}
	addr := pathSuffix("/api/v1/network/bans/", r.URL.Path)
	if addr == "" {
		writeJSONError(w, http.StatusBadRequest, "addr is required")
		return
	}
	lifted := s.banLiftFn(addr)
	if !lifted {
		writeJSONError(w, http.StatusNotFound, "no active ban for this address")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "ban lifted", "addr": addr})
}

// ─── GET /api/v1/network/whitelist ───────────────────────────────────────────
//
// Returns the current peer IP whitelist entries.
// Requires the whitelist-get function to be wired via SetWhitelistGetFunc.
//
// POST /api/v1/network/whitelist
//
// Adds one entry (IP or CIDR) to the live whitelist.  JSON body: {"entry":"1.2.3.4"}
//
// DELETE /api/v1/network/whitelist/:entry
//
// Removes one entry from the live whitelist.

// whitelistAddRequest is the JSON body for POST /api/v1/network/whitelist.
type whitelistAddRequest struct {
	Entry string `json:"entry"`
}

func (s *Server) restNetworkWhitelist(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if s.whitelistGetFn == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "P2P layer not running")
			return
		}
		entries := s.whitelistGetFn()
		if entries == nil {
			entries = []string{}
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"entries": entries})

	case http.MethodPost:
		if s.whitelistAddFn == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "P2P layer not running")
			return
		}
		var req whitelistAddRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
		if req.Entry == "" {
			writeJSONError(w, http.StatusBadRequest, "entry is required")
			return
		}
		// Validate the IP/CIDR format here so we can return 400 (not 500) for
		// malformed entries; any error from whitelistAddFn after this point is a
		// persistence failure and deserves 500.
		if net.ParseIP(req.Entry) == nil {
			if _, _, err := net.ParseCIDR(req.Entry); err != nil {
				writeJSONError(w, http.StatusBadRequest,
					fmt.Sprintf("invalid IP or CIDR: %q", req.Entry))
				return
			}
		}
		if err := s.whitelistAddFn(req.Entry); err != nil {
			writeJSONError(w, http.StatusInternalServerError,
				"whitelist persist failed: "+err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, map[string]string{
			"message": "entry added",
			"entry":   req.Entry,
		})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) restNetworkWhitelistByEntry(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.whitelistRemoveFn == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "P2P layer not running")
		return
	}
	entry := pathSuffix("/api/v1/network/whitelist/", r.URL.Path)
	if entry == "" {
		writeJSONError(w, http.StatusBadRequest, "entry is required")
		return
	}
	removed, err := s.whitelistRemoveFn(entry)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError,
			"whitelist persist failed: "+err.Error())
		return
	}
	if !removed {
		writeJSONError(w, http.StatusNotFound, "entry not found in whitelist")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "entry removed", "entry": entry})
}

// ─── GET/POST /api/v1/network/allowed-peers & DELETE /api/v1/network/allowed-peers/:fp ──

type allowedPeerAddRequest struct {
	Fingerprint string `json:"fingerprint"`
}

func isHexSHA256Fingerprint(fp string) bool {
	if len(fp) != 64 {
		return false
	}
	_, err := hex.DecodeString(fp)
	return err == nil
}

func (s *Server) restNetworkAllowedPeers(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if s.allowedPeersGetFn == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "P2P layer not running")
			return
		}
		entries := s.allowedPeersGetFn()
		if entries == nil {
			entries = []string{}
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"entries": entries})

	case http.MethodPost:
		if s.allowedPeersAddFn == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "P2P layer not running")
			return
		}
		var req allowedPeerAddRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
		fp := strings.ToLower(strings.TrimSpace(req.Fingerprint))
		if !isHexSHA256Fingerprint(fp) {
			writeJSONError(w, http.StatusBadRequest, "fingerprint must be a 64-character hex SHA-256 SPKI digest")
			return
		}
		if err := s.allowedPeersAddFn(fp); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "allowed_peers persist failed: "+err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, map[string]string{
			"message":     "allowed peer added",
			"fingerprint": fp,
		})

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) restNetworkAllowedPeerByFingerprint(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.allowedPeersRemoveFn == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "P2P layer not running")
		return
	}
	fp := strings.ToLower(strings.TrimSpace(pathSuffix("/api/v1/network/allowed-peers/", r.URL.Path)))
	if !isHexSHA256Fingerprint(fp) {
		writeJSONError(w, http.StatusBadRequest, "fingerprint must be a 64-character hex SHA-256 SPKI digest")
		return
	}
	removed, err := s.allowedPeersRemoveFn(fp)
	if err != nil {
		if strings.Contains(err.Error(), "pinned") {
			writeJSONError(w, http.StatusForbidden, err.Error())
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "allowed_peers persist failed: "+err.Error())
		return
	}
	if !removed {
		writeJSONError(w, http.StatusNotFound, "fingerprint not found in allowed_peers")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"message":     "allowed peer removed",
		"fingerprint": fp,
	})
}

// ─── GET /api/v1/network/whitelist-exemptions ─────────────────────────────────
//
// Returns whitelist-exemption events recorded by the P2P layer: each entry is a
// block that arrived from a whitelisted peer far ahead of the node's tip, so
// the automatic ban strike was skipped.  Accepts an optional `since` query
// parameter (Unix milliseconds) to fetch only events recorded after that time.
//
// Response: { "events": [ { ip, peer_addr, block_height, our_tip, at } ] }.
func (s *Server) restNetworkWhitelistExemptions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	if s.whitelistExemptFn == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "P2P layer not running")
		return
	}

	var since time.Time
	if raw := r.URL.Query().Get("since"); raw != "" {
		ms, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "since must be a Unix-ms integer")
			return
		}
		since = time.UnixMilli(ms)
	}

	events := s.whitelistExemptFn(since)
	if events == nil {
		events = []WhitelistExemptionEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"events": events})
}

// ─── GET /api/v1/network/ban-events ──────────────────────────────────────────
//
// Returns peer-ban events recorded by the P2P layer: each entry is a peer that
// was banned for sending repeated out-of-range (wrong-fork) blocks.  Accepts an
// optional `since` query parameter (Unix milliseconds) to fetch only events
// recorded after that time.
//
// Response: { "events": [ { ip, peer_addr, peer_id, reason, violations, ban_duration_secs, at } ] }.
func (s *Server) restNetworkBanEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	if s.banEventFn == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "P2P layer not running")
		return
	}

	var since time.Time
	if raw := r.URL.Query().Get("since"); raw != "" {
		ms, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "since must be a Unix-ms integer")
			return
		}
		since = time.UnixMilli(ms)
	}

	events := s.banEventFn(since)
	if events == nil {
		events = []BanEventEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"events": events})
}

// ─── GET /api/v1/network/stall-events ────────────────────────────────────────
//
// Returns block-fetch stall events recorded by the P2P layer: each entry is a
// peer that failed to serve a requested block within GetBlockStallTimeout.
// ─── GET /api/v1/network/peers ────────────────────────────────────────────────
//
// Returns a snapshot of all currently connected P2P peers with their
// last-reported chain heights and connection direction.  Heights are updated
// on every keepalive Pong reply; a height of 0 means the peer has not yet
// replied to a Ping since connecting.
//
// Useful for monitoring relay-node lag: compare each peer's height against
// the validator's own tip_height to detect sync stalls before they escalate
// to a ban.
//
// Response: [ { "addr": "ip:port", "height": N, "direction": "in"|"out" }, … ].
func (s *Server) restNetworkPeers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	if s.peerListFn == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "P2P layer not running")
		return
	}
	peers := s.peerListFn()
	if peers == nil {
		peers = []PeerListEntry{}
	}
	writeJSON(w, http.StatusOK, peers)
}

// Accepts an optional `since` query parameter (Unix milliseconds) to fetch
// only events recorded after that time.
//
// Response: { "events": [ { peer_addr, stalled_count, at } ] }.
func (s *Server) restNetworkStallEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	if s.stallEventFn == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "P2P layer not running")
		return
	}

	var since time.Time
	if raw := r.URL.Query().Get("since"); raw != "" {
		ms, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "since must be a Unix-ms integer")
			return
		}
		since = time.UnixMilli(ms)
	}

	events := s.stallEventFn(since)
	if events == nil {
		events = []StallEventEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"events": events})
}

// ─── GET /api/v1/network/bootnode-warn-events ─────────────────────────────────
//
// Returns malformed or stale bootnode warning events recorded by the P2P layer.
// Each entry is a configured bootnode that could not be DNS-resolved, or that
// has not been successfully resolved for longer than MaxStaleBootnodeAge.
// Accepts an optional `since` query parameter (Unix milliseconds) to fetch only
// events recorded after that time.
//
// Response: { "events": [ { bootnode, err, age_secs, at } ] }.
func (s *Server) restNetworkBootnodeWarnEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	if s.bootnodeWarnEventFn == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "P2P layer not running")
		return
	}

	var since time.Time
	if raw := r.URL.Query().Get("since"); raw != "" {
		ms, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "since must be a Unix-ms integer")
			return
		}
		since = time.UnixMilli(ms)
	}

	events := s.bootnodeWarnEventFn(since)
	if events == nil {
		events = []BootnodeWarnEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"events": events})
}

// ─── GET /api/v1/network/duplicate-identity-events ───────────────────────────
//
// Returns duplicate-identity fingerprint conflict events recorded by the P2P
// layer: each entry is a peer that presented the same TLS SPKI fingerprint as
// this node's own identity key and was rejected by the identity-conflict guard.
// Accepts an optional `since` query parameter (Unix milliseconds) to fetch only
// events recorded after that time.
//
// Response: { "events": [ { addr, fingerprint, at } ] }.
func (s *Server) restNetworkDuplicateIdentityEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	if s.duplicateIdentityEventFn == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "P2P layer not running")
		return
	}

	var since time.Time
	if raw := r.URL.Query().Get("since"); raw != "" {
		ms, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "since must be a Unix-ms integer")
			return
		}
		since = time.UnixMilli(ms)
	}

	events := s.duplicateIdentityEventFn(since)
	if events == nil {
		events = []DuplicateIdentityEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"events": events})
}

// ─── GET /api/v1/fee-estimate ────────────────────────────────────────────────
//
// Returns the current network base fee per byte and a pre-computed estimate for
// a typical 1-in-2-out RingCT transfer so wallets can show an accurate fee.
//
// Response:
//
//	base_fee_per_byte  uint64  nAPRO per serialized byte (current tip)
//	estimated_fee_napro uint64  fee for a typical 1-in, 2-out APRO transfer
//	estimated_fee_apro  float64 same value converted to APRO (÷ 1e8)
//	tx_size_bytes       int     estimated serialized size used for the above
func (s *Server) restFeeEstimate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}

	// Read current base fee from tip block header.
	var baseFeePerByte = core.InitialBaseFeePerByte
	if tip := s.chain.Tip(); tip != nil && tip.Header.BaseFee > 0 {
		baseFeePerByte = tip.Header.BaseFee
	}
	if baseFeePerByte < core.MinBaseFeePerByte {
		baseFeePerByte = core.MinBaseFeePerByte
	}

	// Typical transfer: 1 input, 2 outputs (payment + change), using the version
	// required by the next block's active consensus rules.
	const typicalInputs = 1
	const typicalOutputs = 2
	txVersion := core.TxVersionCommitmentBinding
	if s.mempool != nil {
		txVersion = s.mempool.NextSpendVersion()
	}
	estimatedFeeNapro := core.ExportedEstimateFeeForVersion(txVersion, typicalInputs, typicalOutputs, baseFeePerByte)
	txSizeBytes := estimatedFeeNapro / baseFeePerByte

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"base_fee_per_byte":   baseFeePerByte,
		"estimated_fee_napro": estimatedFeeNapro,
		"estimated_fee_apro":  float64(estimatedFeeNapro) / 1e8,
		"tx_size_bytes":       txSizeBytes,
		"transaction_version": uint8(txVersion),
	})
}

// ─── GET /api/v1/network/stats (2.1.13) ──────────────────────────────────────

func (s *Server) restNetworkStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}

	tip := s.chain.Tip()
	height := uint64(0)
	var tipHash string
	var tipTime string
	totalTxs := 0

	if tip != nil {
		height = tip.Header.Height
		h := tip.Hash()
		tipHash = fmt.Sprintf("%x", h[:])
		tipTime = time.Unix(0, tip.Header.Timestamp).UTC().Format(time.RFC3339)

		// Count txs in last 10 blocks for TPS approximation
		const window = 10
		windowStart := uint64(0)
		if height >= window {
			windowStart = height - window + 1
		}
		windowTxs := 0
		windowBlocks := 0
		for h2 := windowStart; ; h2++ {
			b := s.chain.GetByHeight(h2)
			if b != nil {
				for txIdx, tx := range b.Txs {
					// Skip block-reward coinbase (always index 0, no inputs).
					// Admin mints (index > 0) are counted as user activity.
					if txIdx == 0 && tx.IsCoinbase() {
						continue
					}
					windowTxs++
				}
				windowBlocks++
			}
			if h2 == height {
				break
			}
		}
		// Use cached counter — maintained atomically as blocks arrive.
		// Avoids O(chain-length) scan on every stats call.
		totalTxs = int(s.TxTotal())

		// TPS estimate: assume ~3s block time
		tps := float64(0)
		if windowBlocks > 1 {
			tps = float64(windowTxs) / (float64(windowBlocks) * 3.0)
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"height":                   height,
			"tip_hash":                 tipHash,
			"tip_time":                 tipTime,
			"total_txs":                totalTxs,
			"mempool_count":            s.mempool.Count(),
			"mempool_bytes":            s.mempool.TotalBytes(),
			"mempool_evictions_total":  s.mempool.EvictionsTotal(),
			"tps_last_10":              tps,
			"block_time_secs":          3,
			"timestamp_rejected_count": s.TimestampRejectedCount(),
			"peer_count":               s.livePeerCount(),
			"pending_handshakes":       s.livePendingHandshakes(),
			"reconnect_backoff_active": s.liveReconnectBackoff(),
			"burn_address":             crypto.MainnetBurnAddress().String(),
			"block_reward_napro":       s.currentBlockRewardNAPRO(),
			"block_reward":             s.currentBlockRewardAPRO(),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"height":                   0,
		"tip_hash":                 "",
		"tip_time":                 "",
		"total_txs":                0,
		"mempool_count":            s.mempool.Count(),
		"burn_address":             crypto.MainnetBurnAddress().String(),
		"block_reward_napro":       s.currentBlockRewardNAPRO(),
		"block_reward":             s.currentBlockRewardAPRO(),
		"mempool_bytes":            s.mempool.TotalBytes(),
		"mempool_evictions_total":  s.mempool.EvictionsTotal(),
		"tps_last_10":              0,
		"timestamp_rejected_count": s.TimestampRejectedCount(),
		"peer_count":               s.livePeerCount(),
		"pending_handshakes":       s.livePendingHandshakes(),
		"reconnect_backoff_active": s.liveReconnectBackoff(),
	})
}

// livePeerCount returns the current P2P peer count, or 0 if not wired.
func (s *Server) livePeerCount() int {
	if s.peerCounter == nil {
		return 0
	}
	return s.peerCounter()
}

// livePendingHandshakes returns the number of inbound connections currently in
// the TLS handshake phase, or 0 if the counter has not been wired (Task #504).
func (s *Server) livePendingHandshakes() int64 {
	if s.pendingHandshakeCounter == nil {
		return 0
	}
	return s.pendingHandshakeCounter()
}

// liveReconnectBackoff reports whether the P2P host is currently holding off
// bootnode redials due to exponential back-off, or false if not wired.
func (s *Server) liveReconnectBackoff() bool {
	if s.reconnectBackoffFlag == nil {
		return false
	}
	return s.reconnectBackoffFlag()
}

// ─── GET /api/v1/validators ──────────────────────────────────────────────────

// validatorResponse is one validator entry returned by the REST API.
type validatorResponse struct {
	PubKey               string                   `json:"pub_key"`
	StakeNAPR            string                   `json:"stake_napr"`
	StakeAPR             float64                  `json:"stake_apr"`
	Status               string                   `json:"status"`
	ActivationEpoch      uint64                   `json:"activation_epoch"`
	UnbondEndBlock       uint64                   `json:"unbond_end_block,omitempty"`
	PendingUnbondingNAPR uint64                   `json:"pending_unbonding_napr"`
	PendingUnbondingAPR  float64                  `json:"pending_unbonding_apr"`
	UnbondingQueue       []unbondingEntryResponse `json:"unbonding_queue"`
	StakeGeneration      string                   `json:"stake_generation"`
	StakeAuthNonce       string                   `json:"stake_auth_nonce"`
	StakeAuthNextNonce   string                   `json:"stake_auth_next_nonce"`
	StakeReference       string                   `json:"stake_reference"`
	StakeAuthGenesis     string                   `json:"stake_auth_genesis"`
	StakeAuthActivation  string                   `json:"stake_auth_activation_height"`
	StakeAuthCurrent     string                   `json:"stake_auth_current_height"`
	StakeAuthExpiryMin   string                   `json:"stake_auth_expiry_min_height"`
	StakeAuthExpiryMax   string                   `json:"stake_auth_expiry_max_height"`
	StakeAuthV2          bool                     `json:"stake_withdrawal_v2_active"`
}

// unbondingEntryResponse is one entry in a validator's partial unbonding queue.
type unbondingEntryResponse struct {
	AmountNAPR     uint64      `json:"amount_napr"`
	AmountAPR      float64     `json:"amount_apr"`
	EndBlock       uint64      `json:"end_block"`
	EndEstimatedMs json.Number `json:"end_estimated_ms"` // exact numeric wall-clock estimate at 1 block/s
}

func validatorToResponse(e core.ValidatorEntry, currentHeight uint64, genesis crypto.Hash32, activation uint64, active bool) validatorResponse {
	queue := make([]unbondingEntryResponse, 0, len(e.UnbondingQueue))
	nowMs := time.Now().UnixMilli()
	for _, ub := range e.UnbondingQueue {
		blocksLeft := uint64(0)
		if ub.EndBlock > currentHeight {
			blocksLeft = ub.EndBlock - currentHeight
		}
		queue = append(queue, unbondingEntryResponse{
			AmountNAPR:     ub.Amount,
			AmountAPR:      float64(ub.Amount) / 1e8,
			EndBlock:       ub.EndBlock,
			EndEstimatedMs: estimatedUnbondTime(nowMs, blocksLeft),
		})
	}
	pending := e.PendingUnbondingNAPR()
	ref := core.StakeReferenceV2(genesis, e.PubKey, e.StakeGeneration, e.StakeNAPR)
	nextNonce := ""
	if e.StakeAuthNonce != ^uint64(0) {
		nextNonce = strconv.FormatUint(e.StakeAuthNonce+1, 10)
	}
	expiryMin := currentHeight
	if expiryMin != ^uint64(0) {
		expiryMin++
	}
	expiryMax := expiryMin
	if expiryMax <= ^uint64(0)-core.StakeWithdrawalMaxExpiryBlocks {
		expiryMax += core.StakeWithdrawalMaxExpiryBlocks
	} else {
		expiryMax = ^uint64(0)
	}
	return validatorResponse{
		PubKey:               e.PubKey.Hex(),
		StakeNAPR:            strconv.FormatUint(e.StakeNAPR, 10),
		StakeAPR:             float64(e.StakeNAPR) / 1e8,
		Status:               e.Status.String(),
		ActivationEpoch:      e.ActivationEpoch,
		UnbondEndBlock:       e.UnbondEndBlock,
		PendingUnbondingNAPR: pending,
		PendingUnbondingAPR:  float64(pending) / 1e8,
		UnbondingQueue:       queue,
		StakeGeneration:      strconv.FormatUint(e.StakeGeneration, 10),
		StakeAuthNonce:       strconv.FormatUint(e.StakeAuthNonce, 10),
		StakeAuthNextNonce:   nextNonce,
		StakeReference:       hex.EncodeToString(ref[:]),
		StakeAuthGenesis:     hex.EncodeToString(genesis[:]),
		StakeAuthActivation:  strconv.FormatUint(activation, 10),
		StakeAuthCurrent:     strconv.FormatUint(currentHeight, 10),
		StakeAuthExpiryMin:   strconv.FormatUint(expiryMin, 10),
		StakeAuthExpiryMax:   strconv.FormatUint(expiryMax, 10),
		StakeAuthV2:          active,
	}
}

func (s *Server) stakeWithdrawalV2Status(currentHeight uint64) (crypto.Hash32, uint64, bool) {
	if s.registry == nil {
		return crypto.Hash32{}, 0, false
	}
	genesis, activation, configured := s.registry.StakeWithdrawalV2Config()
	if !configured || s.lpodMigration == nil || s.lpodMigration.PositionLifecycleVersion != 1 ||
		s.lpodMigration.Genesis != genesis || s.lpodMigration.Height != activation ||
		currentHeight < activation || s.blockStore == nil || s.lpodFinalized == nil {
		return genesis, activation, false
	}
	tip, height, err := s.blockStore.GetTip()
	if err != nil || height != currentHeight {
		return genesis, activation, false
	}
	checkpoint, err := s.blockStore.LoadLPoDCheckpointAt(tip)
	if err != nil || checkpoint == nil || checkpoint.Allocation == nil {
		return genesis, activation, false
	}
	allocation := checkpoint.Allocation
	if allocation.PositionLifecycleVersion != 1 || allocation.Genesis != genesis ||
		allocation.FundingHeight != activation ||
		allocation.ReconciliationRoot != s.lpodMigration.ReconciliationRoot ||
		checkpoint.State.LastHeight != height || !s.lpodFinalized(height, tip) {
		return genesis, activation, false
	}
	after, afterHeight, err := s.blockStore.GetTip()
	return genesis, activation, err == nil && after == tip && afterHeight == height
}

func (s *Server) restValidators(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	if s.registry == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"validators": []interface{}{}})
		return
	}
	currentHeight := uint64(0)
	if tip := s.chain.Tip(); tip != nil {
		currentHeight = tip.Header.Height
	}
	entries := s.registry.AllEntries()
	result := make([]validatorResponse, 0, len(entries))
	genesis, activation, active := s.stakeWithdrawalV2Status(currentHeight)
	for _, e := range entries {
		result = append(result, validatorToResponse(e, currentHeight, genesis, activation, active))
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"validators": result,
		"count":      len(result),
	})
}

// ─── GET /api/v1/validators/{pubkey}/unbonding ───────────────────────────────

func (s *Server) restValidatorUnbonding(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	// Path: /api/v1/validators/{pubkey}/unbonding
	tail := pathSuffix("/api/v1/validators/", r.URL.Path)
	const unbondingSuffix = "/unbonding"
	if !strings.HasSuffix(tail, unbondingSuffix) {
		writeJSONError(w, http.StatusNotFound, "not found; use /api/v1/validators/{pubkey}/unbonding")
		return
	}
	pubHex := strings.TrimSuffix(tail, unbondingSuffix)
	if pubHex == "" {
		writeJSONError(w, http.StatusBadRequest, "pubkey required")
		return
	}
	if s.registry == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"pub_key": pubHex, "pending_unbonding_napr": 0, "pending_unbonding_apr": 0.0, "unbonding_queue": []interface{}{},
		})
		return
	}
	pubBytes, err := hex.DecodeString(pubHex)
	if err != nil || len(pubBytes) != 32 {
		writeJSONError(w, http.StatusBadRequest, "pubkey must be 64 hex chars")
		return
	}
	var pub crypto.ValidatorPubKey = pubBytes
	entry, ok := s.registry.GetEntry(pub)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "validator not found in registry")
		return
	}
	currentHeight := uint64(0)
	if tip := s.chain.Tip(); tip != nil {
		currentHeight = tip.Header.Height
	}
	genesis, activation, active := s.stakeWithdrawalV2Status(currentHeight)
	resp := validatorToResponse(entry, currentHeight, genesis, activation, active)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"pub_key":                      resp.PubKey,
		"stake_napr":                   resp.StakeNAPR,
		"stake_apr":                    resp.StakeAPR,
		"status":                       resp.Status,
		"pending_unbonding_napr":       resp.PendingUnbondingNAPR,
		"pending_unbonding_apr":        resp.PendingUnbondingAPR,
		"unbonding_queue":              resp.UnbondingQueue,
		"stake_generation":             resp.StakeGeneration,
		"stake_auth_nonce":             resp.StakeAuthNonce,
		"stake_auth_next_nonce":        resp.StakeAuthNextNonce,
		"stake_reference":              resp.StakeReference,
		"stake_auth_genesis":           resp.StakeAuthGenesis,
		"stake_auth_activation_height": resp.StakeAuthActivation,
		"stake_auth_current_height":    resp.StakeAuthCurrent,
		"stake_auth_expiry_min_height": resp.StakeAuthExpiryMin,
		"stake_auth_expiry_max_height": resp.StakeAuthExpiryMax,
		"stake_withdrawal_v2_active":   resp.StakeAuthV2,
	})
}

// ─── POST /api/v1/admin/partial-unstake ──────────────────────────────────────

type partialUnstakeRequest struct {
	PubKey     string `json:"pub_key"`     // 64-hex target validator pubkey
	AmountNAPR uint64 `json:"amount_napr"` // nAPRO to withdraw
}

// restAdminPartialUnstake builds a signed StakePartialWithdraw transaction and
// submits it to the mempool.  The node may only unstake its OWN validator
// (pub_key in the request must equal this node's configured validator pubkey).
// This preserves the existing signature invariant (pub.Verify == target) while
// allowing the admin REST endpoint to initiate the withdrawal.
func (s *Server) restAdminPartialUnstake(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	if s.myKey == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "validator key not configured on this node")
		return
	}
	if s.registry == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "validator registry not initialized")
		return
	}

	var req partialUnstakeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if req.AmountNAPR == 0 {
		writeJSONError(w, http.StatusBadRequest, "amount_napr must be > 0")
		return
	}
	pubBytes, err := hex.DecodeString(req.PubKey)
	if err != nil || len(pubBytes) != 32 {
		writeJSONError(w, http.StatusBadRequest, "pub_key must be a 64-hex-char Ed25519 public key")
		return
	}
	targetPub := crypto.ValidatorPubKey(pubBytes)

	// Security: this endpoint can only unstake the local collateral identity,
	// using its height-authorized signer. Cross-validator admin unstake is not
	// supported via REST; validators must submit their own signed tx.
	myPub, identityErr := s.localValidatorIdentity(true)
	if identityErr != nil {
		writeJSONError(w, http.StatusForbidden, identityErr.Error())
		return
	}
	if !myPub.Equals(targetPub) {
		writeJSONError(w, http.StatusForbidden,
			"this endpoint can only unstake the local node's own validator; connect to the target validator's node to initiate its withdrawal")
		return
	}

	// Pre-validate against registry so we fail fast before touching the mempool.
	entry, ok := s.registry.GetEntry(targetPub)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "validator not found in registry")
		return
	}
	effectiveMin := s.registry.CurrentMinStake()
	if entry.StakeNAPR <= req.AmountNAPR {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf(
			"withdrawal %d >= current stake %d; use full StakeWithdraw instead",
			req.AmountNAPR, entry.StakeNAPR))
		return
	}
	remaining := entry.StakeNAPR - req.AmountNAPR
	if remaining < effectiveMin {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf(
			"remaining stake %.4f APRO < minimum %.4f APRO; reduce withdrawal amount",
			float64(remaining)/1e8, float64(effectiveMin)/1e8))
		return
	}

	// Sign the collateral-identity payload with its authorized local key.
	// After rotation, the signing public key differs from targetPub.
	msg := core.StakeSignMsg(core.StakePartialWithdraw, targetPub, req.AmountNAPR)
	sig, err := s.myKey.Sign(msg)
	if err != nil {
		s.log.Error("admin partial unstake: sign failed", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "sign: "+err.Error())
		return
	}
	extra, err := core.EncodeStakeExtra(core.StakePartialWithdraw, targetPub, req.AmountNAPR, sig)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "encode extra: "+err.Error())
		return
	}
	tx := core.Transaction{
		Version: core.TxVersionStake,
		Extra:   extra,
	}
	if err := s.mempool.Add(tx); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "mempool: "+err.Error())
		return
	}

	txHash := tx.Hash()
	txHashHex := fmt.Sprintf("%x", txHash[:])
	s.log.Info("admin partial unstake queued",
		"pub_key", req.PubKey[:8],
		"amount_napr", req.AmountNAPR,
		"tx_hash", txHashHex,
	)

	currentHeight := uint64(0)
	if tip := s.chain.Tip(); tip != nil {
		currentHeight = tip.Header.Height
	}
	endBlock := currentHeight + core.PartialUnbondingBlocks
	endEstimatedMs := time.Now().UnixMilli() + int64(core.PartialUnbondingBlocks)*1000

	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"tx_hash":          txHashHex,
		"pub_key":          req.PubKey,
		"amount_napr":      req.AmountNAPR,
		"amount_apr":       float64(req.AmountNAPR) / 1e8,
		"end_block":        endBlock,
		"end_estimated_ms": endEstimatedMs,
		"status":           "pending",
		"message":          "StakePartialWithdraw transaction submitted to mempool; applied when included in the next block",
	})
}

// ─── POST /api/v1/admin/full-unstake ─────────────────────────────────────────

// restAdminFullUnstake builds a signed StakeWithdraw transaction (full exit)
// and submits it to the mempool.  The validator is immediately moved to the
// ValidatorUnbonding status (inactive, no rewards) and the entire stake is
// locked for UnbondingBlocks (144 000 blocks ≈ 10 days).
func (s *Server) restAdminFullUnstake(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	if s.myKey == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "validator key not configured on this node")
		return
	}
	if s.registry == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "validator registry not initialized")
		return
	}

	// Accept an optional JSON body with pub_key for consistency with the
	// partial-unstake endpoint, but it must equal the local collateral identity.
	var req struct {
		PubKey string `json:"pub_key"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req) // body is optional

	myPub, identityErr := s.localValidatorIdentity(true)
	if identityErr != nil {
		writeJSONError(w, http.StatusForbidden, identityErr.Error())
		return
	}
	myPubHex := fmt.Sprintf("%x", []byte(myPub))

	// If the caller supplied a pub_key, verify it matches this node.
	if req.PubKey != "" && req.PubKey != myPubHex {
		writeJSONError(w, http.StatusForbidden,
			"this endpoint can only unstake the local node's own validator; connect to the target validator's node to initiate its withdrawal")
		return
	}

	entry, ok := s.registry.GetEntry(myPub)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "validator not found in registry")
		return
	}
	totalNAPR := entry.StakeNAPR

	// StakeWithdraw uses amount=0 by convention (full exit).
	msg := core.StakeSignMsg(core.StakeWithdraw, myPub, 0)
	sig, err := s.myKey.Sign(msg)
	if err != nil {
		s.log.Error("admin full unstake: sign failed", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "sign: "+err.Error())
		return
	}
	extra, err := core.EncodeStakeExtra(core.StakeWithdraw, myPub, 0, sig)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "encode extra: "+err.Error())
		return
	}
	tx := core.Transaction{
		Version: core.TxVersionStake,
		Extra:   extra,
	}
	if err := s.mempool.Add(tx); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "mempool: "+err.Error())
		return
	}

	txHash := tx.Hash()
	txHashHex := fmt.Sprintf("%x", txHash[:])
	s.log.Info("admin full unstake queued",
		"pub_key", myPubHex[:8],
		"total_napr", totalNAPR,
		"tx_hash", txHashHex,
	)

	currentHeight := uint64(0)
	if tip := s.chain.Tip(); tip != nil {
		currentHeight = tip.Header.Height
	}
	endBlock := currentHeight + core.UnbondingBlocks
	endEstimatedMs := time.Now().UnixMilli() + int64(core.UnbondingBlocks)*6000 // 6 s/block

	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"tx_hash":          txHashHex,
		"pub_key":          myPubHex,
		"amount_napr":      totalNAPR,
		"amount_apr":       float64(totalNAPR) / 1e8,
		"end_block":        endBlock,
		"end_estimated_ms": endEstimatedMs,
		"status":           "pending",
		"message":          "StakeWithdraw transaction submitted to mempool; validator enters unbonding immediately",
	})
}

// restMyValidator exposes the node's own validator pubkey so the admin panel
// can show the "Withdraw Excess Stake" action only for the locally-managed validator.
func (s *Server) restMyValidator(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	state := s.localValidatorNetworkState()
	if !state.KeyLoaded {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"pub_key":             nil,
			"registered_active":   false,
			"p2p_connected":       state.P2PConnected,
			"online":              false,
			"sync_healthy":        false,
			"peer_count":          state.PeerCount,
			"max_peer_lag_blocks": state.MaxPeerLagBlocks,
		})
		return
	}
	pub, identityErr := s.localValidatorIdentity(false)
	if identityErr != nil {
		writeJSONError(w, http.StatusForbidden, identityErr.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"pub_key":             pub.Hex(),
		"registered_active":   state.RegistryActive,
		"p2p_connected":       state.P2PConnected,
		"online":              state.Online,
		"sync_healthy":        state.SyncHealthy,
		"peer_count":          state.PeerCount,
		"max_peer_lag_blocks": state.MaxPeerLagBlocks,
	})
}

// restUTXODecoys handles GET /api/v1/utxos/decoys?count=N
//
// Phase 2: returns N randomly-sampled UTXOs from the active UTXO set for use
// as ring decoys.  count defaults to 120 (8 inputs × 15 decoys) and is capped
// at 512 to prevent abuse.  The response is safe to cache briefly — callers
// should request fresh decoys for every transaction.
// restKeyImageIsSpent checks whether a key image has been recorded as spent
// in the ki/ LevelDB index.  This is the authoritative Monero-style spent check:
// a key image present in ki/ belongs to a confirmed ring-sig transaction and its
// source UTXO can never be spent again.
//
// GET /api/v1/keyimage/{ki_hex}/is-spent
// Response: {"is_spent": true|false}.
func (s *Server) restKeyImageIsSpent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	// Path: /api/v1/keyimage/{ki_hex}/is-spent
	// pathSuffix strips the "/api/v1/keyimage/" prefix; the remainder is
	// "{ki_hex}/is-spent" or just "{ki_hex}".
	tail := pathSuffix("/api/v1/keyimage/", r.URL.Path)
	parts := strings.SplitN(tail, "/", 2)
	kiHex := parts[0]
	if len(kiHex) != 64 {
		writeJSONError(w, http.StatusBadRequest,
			"key image must be 64 hex characters (32 bytes)")
		return
	}
	b, err := hex.DecodeString(kiHex)
	if err != nil || len(b) != 32 {
		writeJSONError(w, http.StatusBadRequest, "invalid key image hex: "+err.Error())
		return
	}
	var ki crypto.KeyImage
	copy(ki[:], b)

	if s.blockStore == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "block store not available")
		return
	}
	spent, err := s.blockStore.IsKeyImageSpent(ki)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError,
			"key image lookup: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"is_spent": spent})
}

func (s *Server) restUTXODecoys(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	const defaultCount = 120
	const maxCount = 512
	count := defaultCount
	rawID, rawAddress := "", ""
	snapshotScoped := false
	if r.Method == http.MethodPost {
		var request struct {
			Count      int    `json:"count"`
			Address    string `json:"address"`
			SnapshotID string `json:"snapshot_id"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&request); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid snapshot decoy request")
			return
		}
		if request.Count <= 0 || request.Count > maxCount || request.Address == "" || request.SnapshotID == "" {
			writeJSONError(w, http.StatusBadRequest, "count, address, and snapshot_id are required")
			return
		}
		count, rawID, rawAddress, snapshotScoped = request.Count, request.SnapshotID, request.Address, true
	} else if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET or snapshot-scoped POST only")
		return
	} else if r.URL.Query().Get("address") != "" || r.URL.Query().Get("snapshot_id") != "" {
		writeJSONError(w, http.StatusBadRequest, "snapshot-bound decoys require POST")
		return
	} else if raw := r.URL.Query().Get("count"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			writeJSONError(w, http.StatusBadRequest, "count must be a positive integer")
			return
		}
		if n > maxCount {
			n = maxCount
		}
		count = n
	}
	if s.utxos == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "ring members unavailable")
		return
	}

	// Browser-local signers build v5 CLSAG transactions, whose ring commits
	// bind every member to the canonical on-chain commitment. Sample from the
	// persistent ring-member store rather than the legacy spent-only pool.
	type decoyEntry struct {
		OneTimePubHex   string `json:"one_time_pub_hex"`
		AmountCommitHex string `json:"amount_commit_hex"`
	}
	if snapshotScoped {
		address, err := validSnapshotAddress(rawAddress)
		if err != nil || rawID == "" {
			writeJSONError(w, http.StatusBadRequest, "valid address and snapshot_id are required")
			return
		}
		if s.walletSnapshots == nil {
			writeSnapshotLeaseError(w, errWalletSnapshotExpired)
			return
		}
		lease := s.acquireWalletSnapshot(w, rawID, address)
		if lease == nil {
			return
		}
		defer lease.Release()
		if s.utxos == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "ring members unavailable")
			return
		}
		type snapshotDecoy struct {
			TxHash       string `json:"tx_hash"`
			OutputIndex  uint32 `json:"out_idx"`
			BlockHeight  uint64 `json:"block_height"`
			OneTimePub   string `json:"one_time_pub"`
			TxPubKey     string `json:"tx_pub_key"`
			AmountCommit string `json:"amount_commit"`
			EncAmount    string `json:"enc_amount"`
		}
		// The caller's count is bounded above, but keep initial allocation
		// independent of request data so future parser changes cannot turn it
		// into an attacker-sized preallocation.
		excluded := make(map[crypto.Point32]bool)
		outputs := make([]snapshotDecoy, 0, defaultCount)
		for attempt := 0; attempt < 8 && len(outputs) < count; attempt++ {
			candidates := s.utxos.SampleCLSAGDecoys(count-len(outputs), excluded)
			if len(candidates) == 0 {
				break
			}
			for _, d := range candidates {
				excluded[d.OneTimePub] = true
				member, err := lease.entry.read.LookupRingMember(d.OneTimePub)
				if err != nil {
					writeJSONError(w, http.StatusInternalServerError, "pinned ring member lookup failed")
					return
				}
				// The sampler reads the live ring index. A block may have
				// landed after this wallet pin, or a rollback may have changed
				// the index, so keep only exact pairs present in the pin.
				// Retry a bounded number of times rather than mixing snapshots.
				if member == nil || member.OneTimePub != d.OneTimePub ||
					member.AmountCommit != d.AmountCommit || member.ProtocolLocked ||
					member.BlockHeight > lease.entry.height {
					continue
				}
				outputs = append(outputs, snapshotDecoy{
					TxHash: fmt.Sprintf("%x", member.TxHash[:]), OutputIndex: member.OutputIndex,
					BlockHeight: member.BlockHeight, OneTimePub: fmt.Sprintf("%x", member.OneTimePub[:]),
					TxPubKey: fmt.Sprintf("%x", member.TxPubKey[:]), AmountCommit: fmt.Sprintf("%x", member.AmountCommit[:]),
					EncAmount: fmt.Sprintf("%x", member.EncAmount[:]),
				})
			}
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"snapshot_id": rawID, "checkpoint_hash": fmt.Sprintf("%x", lease.entry.hash[:]),
			"checkpoint_height": lease.entry.height, "count": len(outputs), "outputs": outputs,
		})
		return
	}
	decoys := s.utxos.SampleCLSAGDecoys(count, nil)
	entries := make([]decoyEntry, len(decoys))
	for i, d := range decoys {
		entries[i] = decoyEntry{
			OneTimePubHex:   fmt.Sprintf("%x", d.OneTimePub[:]),
			AmountCommitHex: fmt.Sprintf("%x", d.AmountCommit[:]),
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"decoys": entries,
		"count":  len(entries),
	})
}

func (s *Server) restUTXO(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Has("snapshot_id") {
		s.restUTXOSnapshot(w, r)
		return
	}
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	// Path: /api/v1/utxo/{txhash}/{idx}
	tail := pathSuffix("/api/v1/utxo/", r.URL.Path)
	parts := strings.SplitN(tail, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		writeJSONError(w, http.StatusBadRequest, "path must be /api/v1/utxo/{txhash}/{idx}")
		return
	}
	txHashHex := parts[0]
	idxStr := parts[1]

	txHashBytes, err := hex.DecodeString(txHashHex)
	if err != nil || len(txHashBytes) != 32 {
		writeJSONError(w, http.StatusBadRequest, "txhash must be 64 hex characters")
		return
	}
	var txHash crypto.Hash32
	copy(txHash[:], txHashBytes)

	idx64, err := strconv.ParseUint(idxStr, 10, 32)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "idx must be a non-negative integer")
		return
	}
	outIdx := uint32(idx64)

	utxo := s.utxos.Get(txHash, outIdx)

	// Public output material is returned for offline/browser signers. It contains
	// no wallet credentials and lets a local scanner prove ownership.
	var amountCommit crypto.Commitment
	var oneTimePub, txPubKey crypto.Point32
	var encAmount [8]byte
	var blockHeight uint64
	found := false

	if utxo != nil {
		// Cross-check the su/ spent-UTXO index even when the UTXO is present
		// in the in-memory UTXOSet.  The in-memory set does not track spent
		// status by (txhash, outIdx) — it only tracks spent key images.  A
		// UTXO can therefore appear in s.utxos while su/ records it as spent
		// (populated by --rebuild-spent-index or normal block processing),
		// causing the endpoint to incorrectly report exists=true for a spent
		// output.  Consistent behavior: if su/ says spent, report not-found.
		if s.blockStore != nil && s.blockStore.IsUTXOSpent(txHash, outIdx) {
			// Spent — fall through to not-found handling.
		} else {
			amountCommit = utxo.AmountCommit
			oneTimePub, txPubKey, encAmount = utxo.OneTimePub, utxo.TxPubKey, utxo.EncAmount
			blockHeight = utxo.BlockHeight
			found = true
		}
	} else if s.blockStore != nil {
		// Fallback: check the persistent u/ LevelDB store.  This covers UTXOs from
		// blocks that pre-date the current in-memory window (e.g. after a restart or
		// when the UTXOSet was rebuilt from a snapshot that omitted old entries).
		//
		// u/ records are intentionally never deleted on spend (utxoMissingReason
		// needs them to distinguish "never existed" from "spent").  Cross-check
		// the su/ spent-UTXO index so a spent output is not mis-reported as
		// exists=true via this fallback path.
		if su, suErr := s.blockStore.GetUTXO(txHash, outIdx); suErr == nil && su != nil {
			if !s.blockStore.IsUTXOSpent(txHash, outIdx) {
				amountCommit = su.AmountCommit
				oneTimePub, txPubKey, encAmount = su.OneTimePub, su.TxPubKey, su.EncAmount
				blockHeight = su.BlockHeight
				found = true
			}
			// else: record present in u/ but su/ marks it spent → not found.
		}
	}

	if !found {
		writeJSONError(w, http.StatusNotFound, s.utxoMissingReason(txHash, outIdx))
		return
	}

	resp := map[string]interface{}{
		"tx_hash":           txHashHex,
		"out_idx":           outIdx,
		"amount_commit_hex": fmt.Sprintf("%x", amountCommit[:]),
		"one_time_pub_hex":  fmt.Sprintf("%x", oneTimePub[:]),
		"tx_pub_key_hex":    fmt.Sprintf("%x", txPubKey[:]),
		"enc_amount_hex":    fmt.Sprintf("%x", encAmount[:]),
		"exists":            true,
		"block_height":      blockHeight,
	}
	binding, version, found := s.amountBindingForOutput(txHash, outIdx, blockHeight)
	if found {
		resp["tx_version"] = uint8(version)
		required := version == core.TxVersionAmountBinding || version == core.TxVersionAVMAmountBinding
		if required && binding == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "amount-binding proof unavailable for active output")
			return
		}
		if binding != nil {
			resp["amount_binding"] = binding
		}
	}
	// Once CLSAG is active, absence from su/ cannot prove that a particular
	// output is unspent: v5 intentionally hides the real ring member. Owners
	// must derive the output key image and query /api/v1/keyimage/{ki}/is-spent.
	// Keep "exists" as an output-existence statement and expose the spentness
	// boundary explicitly so wallets cannot silently treat HTTP 200 as proof.
	spentStatus := "unspent"
	if s.mempool != nil {
		cfg := s.mempool.MempoolConfig()
		if cfg.RingCTCLSAGActivationHeight > 0 &&
			s.chain != nil && s.chain.Height()+1 >= cfg.RingCTCLSAGActivationHeight {
			spentStatus = "unknown_key_image_required"
		}
	}
	resp["spent_status"] = spentStatus
	// Include block_timestamp when the source block is available.
	// Try the in-memory sliding window first; fall back to blockStore for
	// blocks older than the in-memory window (archive nodes and restarted nodes).
	if blk := s.chain.GetByHeight(blockHeight); blk != nil {
		resp["block_timestamp"] = time.Unix(0, blk.Header.Timestamp).UTC().Format(time.RFC3339)
	} else if s.blockStore != nil {
		heightStr := strconv.FormatUint(blockHeight, 10)
		fullBlk, prunedBlk, _ := s.lookupBlockFromDisk(heightStr)
		switch {
		case fullBlk != nil:
			resp["block_timestamp"] = time.Unix(0, fullBlk.Header.Timestamp).UTC().Format(time.RFC3339)
		case prunedBlk != nil:
			resp["block_timestamp"] = time.Unix(0, prunedBlk.Timestamp).UTC().Format(time.RFC3339)
		}
	}

	// In light-pruning mode, include blocks_until_pruned so the CLI can
	// reject stake attempts whose UTXO block will be pruned before unbonding
	// completes.  Rules:
	//   - tipHeight >= pruneAt: block is already at/past the prune boundary →
	//     report 0 so the CLI's < PartialUnbondingBlocks guard always fires.
	//   - tipHeight < pruneAt and blocksLeft ≤ max(keepBlocks/10,
	//     PartialUnbondingBlocks): report the exact remaining block count.
	//   - Otherwise (safely far): omit the field.
	// The field is never emitted on archive nodes or when keepBlocks is zero.
	if s.pruningMode == "light" && s.keepBlocks > 0 {
		if tip := s.chain.Tip(); tip != nil {
			tipHeight := tip.Header.Height
			// pruneAt is the tip height at which this UTXO's block is pruned.
			pruneAt := blockHeight + s.keepBlocks
			if tipHeight >= pruneAt {
				// At or past the prune boundary — report 0 so the CLI rejects.
				resp["blocks_until_pruned"] = uint64(0)
			} else {
				// threshold = max(10% of window, PartialUnbondingBlocks)
				threshold := s.keepBlocks / 10
				if threshold < core.PartialUnbondingBlocks {
					threshold = core.PartialUnbondingBlocks
				}
				blocksLeft := pruneAt - tipHeight
				if blocksLeft <= threshold {
					resp["blocks_until_pruned"] = blocksLeft
				}
			}
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

func outputIndexInRange(outIndex uint32, outputCount int) bool {
	return outputCount >= 0 && uint64(outIndex) < uint64(outputCount)
}

func (s *Server) amountBindingForOutput(txHash crypto.Hash32, outIndex uint32, height uint64) (*crypto.AmountBinding, core.TxVersion, bool) {
	if s.chain == nil {
		return nil, 0, false
	}
	block := s.chain.GetByHeight(height)
	if block == nil {
		return nil, 0, false
	}
	for i := range block.Txs {
		tx := &block.Txs[i]
		if tx.Hash() != txHash || !outputIndexInRange(outIndex, len(tx.Outputs)) {
			continue
		}
		return tx.Outputs[outIndex].AmountBinding, tx.Version, true
	}
	return nil, 0, false
}

func (s *Server) restUTXOSnapshot(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	tail := pathSuffix("/api/v1/utxo/", r.URL.Path)
	parts := strings.SplitN(tail, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		writeJSONError(w, http.StatusBadRequest, "path must be /api/v1/utxo/{txhash}/{idx}")
		return
	}
	hashBytes, err := hex.DecodeString(parts[0])
	if err != nil || len(hashBytes) != 32 {
		writeJSONError(w, http.StatusBadRequest, "txhash must be 64 hex characters")
		return
	}
	index, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "idx must be a non-negative integer")
		return
	}
	address, err := validSnapshotAddress(r.URL.Query().Get("address"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "valid address required")
		return
	}
	lease := s.acquireWalletSnapshot(w, r.URL.Query().Get("snapshot_id"), address)
	if lease == nil {
		return
	}
	defer lease.Release()

	var txHash crypto.Hash32
	copy(txHash[:], hashBytes)
	outIndex := uint32(index)
	utxo, err := lease.entry.read.GetUTXO(txHash, outIndex)
	if err != nil {
		writeWalletSnapshotError(w, http.StatusServiceUnavailable, "SNAPSHOT_QUERY_FAILED", "pinned output lookup unavailable")
		return
	}
	spent, err := lease.entry.read.IsUTXOSpentChecked(txHash, outIndex)
	if err != nil {
		writeWalletSnapshotError(w, http.StatusServiceUnavailable, "SNAPSHOT_QUERY_FAILED", "pinned spent-output lookup unavailable")
		return
	}
	if utxo == nil || spent {
		writeJSONError(w, http.StatusNotFound, "source is not active at the pinned checkpoint")
		return
	}

	spentStatus := "unspent"
	if s.mempool != nil {
		cfg := s.mempool.MempoolConfig()
		if cfg.RingCTCLSAGActivationHeight > 0 &&
			lease.entry.height+1 >= cfg.RingCTCLSAGActivationHeight {
			spentStatus = "unknown_key_image_required"
		}
	}
	resp := map[string]interface{}{
		"tx_hash": fmt.Sprintf("%x", txHash[:]), "out_idx": outIndex,
		"amount_commit_hex": fmt.Sprintf("%x", utxo.AmountCommit[:]),
		"one_time_pub_hex":  fmt.Sprintf("%x", utxo.OneTimePub[:]),
		"tx_pub_key_hex":    fmt.Sprintf("%x", utxo.TxPubKey[:]),
		"enc_amount_hex":    fmt.Sprintf("%x", utxo.EncAmount[:]),
		"exists":            true, "block_height": utxo.BlockHeight, "spent_status": spentStatus,
		"snapshot_id": lease.entry.id, "checkpoint_height": lease.entry.height,
		"checkpoint_hash": fmt.Sprintf("%x", lease.entry.hash[:]),
	}
	metadataReader := walletOutputMetadataReader{read: lease.entry.read}
	if err := metadataReader.attach(resp, utxo); err != nil {
		writeWalletSnapshotError(w, http.StatusServiceUnavailable, "SNAPSHOT_QUERY_FAILED", "canonical output metadata unavailable")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) restAdminStakeDeposit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	if s.myKey == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "validator key not configured on this node")
		return
	}

	var req stakeDepositRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	// ── Validate fields ────────────────────────────────────────────────────────
	if req.AmountNAPR == 0 {
		writeJSONError(w, http.StatusBadRequest, "amount_napr must be > 0")
		return
	}
	pubBytes, err := hex.DecodeString(req.PubKey)
	if err != nil || len(pubBytes) != 32 {
		writeJSONError(w, http.StatusBadRequest, "pub_key must be a 64-hex-char Ed25519 public key")
		return
	}
	targetPub := crypto.ValidatorPubKey(pubBytes)

	// Only the local collateral identity can be used. Its height-authorized key
	// signs the identity-bound (pub, amount, utxo) payload.
	myPub, identityErr := s.localValidatorIdentity(true)
	if identityErr != nil {
		writeJSONError(w, http.StatusForbidden, identityErr.Error())
		return
	}
	if !myPub.Equals(targetPub) {
		writeJSONError(w, http.StatusForbidden,
			"pub_key must match this node's configured validator key")
		return
	}

	txHashBytes, err := hex.DecodeString(req.UTXOTxHash)
	if err != nil || len(txHashBytes) != 32 {
		writeJSONError(w, http.StatusBadRequest, "utxo_txhash must be a 64-hex-char transaction hash")
		return
	}
	var burnTxHash crypto.Hash32
	copy(burnTxHash[:], txHashBytes)

	// ── Pre-flight UTXO existence check ───────────────────────────────────────
	// Verify the burn UTXO is present in the active set before signing and
	// encoding the payload.  In light-pruning mode a missing UTXO likely means
	// the originating block was stripped; return a descriptive error so the
	// operator knows to use an archive node or acquire a newer UTXO.
	burnUTXO := s.utxos.Get(burnTxHash, req.UTXOOutIdx)
	if burnUTXO == nil {
		writeJSONError(w, http.StatusUnprocessableEntity,
			s.utxoMissingReason(burnTxHash, req.UTXOOutIdx))
		return
	}

	// Resolve the blinding factor: stealth scan-recovered outputs pass
	// blind_hex="" and supply hs_scalar_hex so the node derives the blind
	// deterministically via DeterministicPaymentBlind(HsScalar, amount).
	var burnBlind crypto.BlindFactor
	if req.BlindHex == "" {
		// Stealth path: derive blind from ECDH shared secret + amount.
		if req.HsScalarHex == "" {
			writeJSONError(w, http.StatusBadRequest,
				"blind_hex is empty; supply hs_scalar_hex for stealth scan-recovered outputs")
			return
		}
		hsBytes, hsErr := hex.DecodeString(req.HsScalarHex)
		if hsErr != nil || len(hsBytes) != 32 {
			writeJSONError(w, http.StatusBadRequest, "hs_scalar_hex must be a 64-hex-char scalar")
			return
		}
		var hsScalar crypto.Scalar32
		copy(hsScalar[:], hsBytes)
		derivedBlind, bErr := crypto.DeterministicPaymentBlind(hsScalar, req.AmountNAPR)
		if bErr != nil {
			writeJSONError(w, http.StatusBadRequest, "derive blind from hs_scalar_hex: "+bErr.Error())
			return
		}
		burnBlind = derivedBlind
	} else {
		// Transparent path: caller supplies the explicit blinding factor.
		blindBytes, blindErr := hex.DecodeString(req.BlindHex)
		if blindErr != nil || len(blindBytes) != 32 {
			writeJSONError(w, http.StatusBadRequest, "blind_hex must be a 64-hex-char blinding factor")
			return
		}
		copy(burnBlind[:], blindBytes)
	}

	// ── Pre-mempool commitment check ───────────────────────────────────────────
	// Recompute Commit(amount, blind) and require it to equal the UTXO's
	// on-chain AmountCommit.  A mismatch means the caller supplied a wrong
	// amount or blinding factor; reject before the tx ever reaches the mempool.
	expectedCommit, commitErr := crypto.Commit(req.AmountNAPR, burnBlind)
	if commitErr != nil {
		writeJSONError(w, http.StatusBadRequest, "commitment computation failed: "+commitErr.Error())
		return
	}
	if expectedCommit != burnUTXO.AmountCommit {
		writeJSONError(w, http.StatusUnprocessableEntity,
			fmt.Sprintf("commitment mismatch: Commit(amount=%d, blind) does not equal the UTXO's on-chain AmountCommit — verify amount_napr and blind_hex", req.AmountNAPR))
		return
	}

	// ── Sign ───────────────────────────────────────────────────────────────────
	msg := core.StakeSignMsgV2(core.StakeDeposit, targetPub, req.AmountNAPR, burnTxHash, req.UTXOOutIdx)
	sig, err := s.myKey.Sign(msg)
	if err != nil {
		s.log.Error("admin stake deposit: sign failed", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "sign: "+err.Error())
		return
	}

	// Select v4 when the caller supplies the key-image DLEQ proof. This is
	// required once all validators reach the coordinated activation height.
	proofFields := []string{
		req.KeyImageHex, req.ProofCommitmentGHex, req.ProofCommitmentHpHex, req.ProofResponseHex,
	}
	hasProofField := false
	for _, value := range proofFields {
		hasProofField = hasProofField || value != ""
	}
	var extra []byte
	if hasProofField {
		decoded := make([][]byte, len(proofFields))
		for i, value := range proofFields {
			raw, decodeErr := hex.DecodeString(value)
			if decodeErr != nil || len(raw) != 32 {
				writeJSONError(w, http.StatusBadRequest, "all key-image proof fields must be exactly 64 hex characters")
				return
			}
			decoded[i] = raw
		}
		var keyImage crypto.KeyImage
		copy(keyImage[:], decoded[0])
		proof := crypto.KeyImageDLEQProof{}
		copy(proof.CommitmentG[:], decoded[1])
		copy(proof.CommitmentHp[:], decoded[2])
		copy(proof.Response[:], decoded[3])
		context := core.StakeKeyImageProofContext(
			core.StakeDeposit, targetPub, req.AmountNAPR, burnTxHash, req.UTXOOutIdx, burnBlind,
		)
		if verifyErr := crypto.VerifyKeyImageProof(burnUTXO.OneTimePub, keyImage, context, proof); verifyErr != nil {
			writeJSONError(w, http.StatusUnprocessableEntity, "invalid collateral key-image proof")
			return
		}
		spent, spentErr := s.utxos.HasSpentKeyImage(keyImage)
		if spentErr != nil {
			s.log.Error("admin stake deposit: key-image spentness read failed", "err", spentErr)
			writeJSONError(w, http.StatusServiceUnavailable, "cannot verify collateral spentness")
			return
		}
		if spent {
			writeJSONError(w, http.StatusUnprocessableEntity, "collateral key image is already spent")
			return
		}
		extra, err = core.EncodeStakeExtraV4(
			core.StakeDeposit, targetPub, req.AmountNAPR, sig,
			burnTxHash, req.UTXOOutIdx, burnBlind, keyImage, proof,
		)
	} else {
		extra, err = core.EncodeStakeExtraV2(
			core.StakeDeposit, targetPub, req.AmountNAPR, sig,
			burnTxHash, req.UTXOOutIdx, burnBlind,
		)
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "encode extra: "+err.Error())
		return
	}

	// ── Submit to mempool ──────────────────────────────────────────────────────
	tx := core.Transaction{
		Version: core.TxVersionStake,
		Extra:   extra,
	}
	if err := s.mempool.Add(tx); err != nil {
		writeJSONError(w, http.StatusBadRequest, "mempool: "+err.Error())
		return
	}

	txHash := tx.Hash()
	txHashHex := fmt.Sprintf("%x", txHash[:])
	s.log.Info("admin stake deposit queued",
		"pub_key", req.PubKey[:8],
		"amount_napr", req.AmountNAPR,
		"utxo_txhash", req.UTXOTxHash[:8],
		"tx_hash", txHashHex,
	)

	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"tx_hash":      txHashHex,
		"pub_key":      req.PubKey,
		"amount_napr":  req.AmountNAPR,
		"amount_apr":   float64(req.AmountNAPR) / 1e8,
		"utxo_txhash":  req.UTXOTxHash,
		"utxo_out_idx": req.UTXOOutIdx,
		"status":       "pending",
		"message":      "StakeDeposit v2 transaction submitted to mempool; applied when included in the next block",
	})
}

// ─── POST /api/v1/admin/stake-deposit ────────────────────────────────────────

// stakeDepositRequest is the JSON body for POST /api/v1/admin/stake-deposit.
// The node signs the deposit on behalf of its own configured validator key.
type stakeDepositRequest struct {
	PubKey               string `json:"pub_key"`
	AmountNAPR           uint64 `json:"amount_napr"`
	UTXOTxHash           string `json:"utxo_txhash"`
	UTXOOutIdx           uint32 `json:"utxo_out_idx"`
	BlindHex             string `json:"blind_hex"`
	HsScalarHex          string `json:"hs_scalar_hex"`
	KeyImageHex          string `json:"key_image_hex,omitempty"`
	ProofCommitmentGHex  string `json:"proof_a_hex,omitempty"`
	ProofCommitmentHpHex string `json:"proof_b_hex,omitempty"`
	ProofResponseHex     string `json:"proof_z_hex,omitempty"`
}

// ─── POST /api/v1/stake ───────────────────────────────────────────────────────

// stakeBroadcastRequest is the JSON body for POST /api/v1/stake.
// The caller supplies a pre-signed deposit or chain-bound withdrawal payload.
type stakeBroadcastRequest struct {
	TxExtraHex string `json:"tx_extra_hex"` // hex-encoded 173-byte v2 stake payload
}

// localOnly requires both the actual TCP peer and the HTTP Host to be loopback.
// Forwarded headers are deliberately ignored: only RemoteAddr establishes the
// peer, while the independent Host check prevents DNS rebinding.
func (s *Server) localOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		remoteHost, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			writeJSONError(w, http.StatusForbidden, "forbidden: admin endpoints require a loopback TCP peer")
			return
		}
		remoteIP := net.ParseIP(remoteHost)
		if remoteIP == nil || !remoteIP.IsLoopback() {
			writeJSONError(w, http.StatusForbidden, "forbidden: admin endpoints require a loopback TCP peer")
			return
		}

		host := r.Host
		if h, _, splitErr := net.SplitHostPort(host); splitErr == nil {
			host = h
		}
		hostIP := net.ParseIP(host)
		if host == "" || (host != "localhost" && (hostIP == nil || !hostIP.IsLoopback())) {
			writeJSONError(w, http.StatusForbidden, "forbidden: admin endpoints are local-only")
			return
		}
		next(w, r)
	}
}

func isMutationMethod(method string) bool {
	return method == http.MethodPost || method == http.MethodPut ||
		method == http.MethodPatch || method == http.MethodDelete
}

func (s *Server) requireAPIKey(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if isMutationMethod(r.Method) {
			if err := s.checkBrowserMutation(r, true); err != nil {
				writeJSONError(w, http.StatusForbidden, err.Error())
				return
			}
			if r.Method != http.MethodDelete && !isJSONContentType(r.Header.Get("Content-Type")) {
				writeJSONError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
				return
			}
			if r.ContentLength > maxPrivilegedRequestBody {
				writeJSONError(w, http.StatusRequestEntityTooLarge, "request body too large")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxPrivilegedRequestBody)
		}
		if !s.apiKeyMatches(r.Header.Get("X-API-Key")) {
			writeJSONError(w, http.StatusUnauthorized, "missing or invalid X-API-Key")
			return
		}
		next(w, r)
	}
}

func (s *Server) requireMutationAPIKey(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !isMutationMethod(r.Method) {
			next(w, r)
			return
		}
		s.requireAPIKey(next)(w, r)
	}
}

// ─── POST /api/v1/admin/mint ──────────────────────────────────────────────────

// mintRequest is the JSON body for the admin mint endpoint.
type mintRequest struct {
	Address        string  `json:"address"`         // Aperod wallet address
	AmountAPR      float64 `json:"amount_apr"`      // amount in APRO, fractional allowed (converted to nAPRO internally)
	IdempotencyKey string  `json:"idempotency_key"` // caller-generated retry key
}

// mintResponse is returned on success.
type mintResponse struct {
	TxHash    string  `json:"tx_hash"`
	AmountAPR float64 `json:"amount_apr"`
	// AmountNAPR is the authoritative minted amount in nAPRO — the exact
	// integer value passed to the mint scheduler and committed on-chain.
	// Serialized as a decimal STRING so JavaScript callers can parse it
	// losslessly with BigInt (a JSON number would be rounded above 2^53).
	// Callers must persist/verify against this value, not the float echo.
	AmountNAPR string `json:"amount_napr"`
	Address    string `json:"address"`
	BlindHex   string `json:"blind_hex"` // hex-encoded blind factor used for the commitment
	Height     uint64 `json:"height"`    // block height the mint was committed at
}

// adminMintWaitTimeout bounds how long restAdminMint waits for the scheduled
// mint to be committed.  Must stay comfortably below the API server's own
// 30 s HTTP timeout for /api/v1/admin/mint, and comfortably above the block
// time (3 s) so a mint queued right after a tick still lands in the next slot.
const adminMintWaitTimeout = 25 * time.Second

// ─── GET /api/v1/network/identity ────────────────────────────────────────────

// restNetworkIdentity returns the node's P2P TLS fingerprint, listen address,
// and node ID.  Requires the X-API-Key header when an API key is configured.
func (s *Server) restNetworkIdentity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	if s.apiKey != "" && !s.apiKeyMatches(r.Header.Get("X-API-Key")) {
		writeJSONError(w, http.StatusUnauthorized, "missing or invalid X-API-Key")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"node_id":         s.nodeID,
		"tls_fingerprint": s.tlsFingerprint,
		"listen_addr":     s.p2pListenAddr,
	})
}

// restAdminMint creates a coinbase-style mint transaction and adds it to the mempool.
// Called by the Node.js API server after it records the mint in PostgreSQL.
// Requires X-API-Key when an API key is configured; also restricted to localhost
// by the localOnly() wrapper so it is never reachable from the open internet.
func (s *Server) restAdminMint(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var req mintRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	if req.Address == "" {
		writeJSONError(w, http.StatusBadRequest, "address required")
		return
	}
	if strings.TrimSpace(req.IdempotencyKey) == "" || len(req.IdempotencyKey) > 128 {
		writeJSONError(w, http.StatusBadRequest, "idempotency_key must be between 1 and 128 bytes")
		return
	}
	if err := crypto.Validate(crypto.Address(req.Address)); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid address: "+err.Error())
		return
	}
	if s.rewardAddress != "" && req.Address == s.rewardAddress {
		writeJSONError(w, http.StatusBadRequest,
			"cannot admin-mint to the validator reward address: the per-block coinbase reward would collide with the same one-time pub")
		return
	}
	if math.IsNaN(req.AmountAPR) || math.IsInf(req.AmountAPR, 0) || req.AmountAPR <= 0 || req.AmountAPR > 10_000_000_000 {
		writeJSONError(w, http.StatusBadRequest, "amount_apr must be > 0 and <= 10000000000")
		return
	}

	// Convert APRO → nAPRO (1 APRO = 10^8 nAPRO). Round to the nearest nAPRO
	// to absorb float64 rounding error; amounts are validated above to be
	// well within uint64 range so the conversion cannot overflow.
	const nAPRPerAPR float64 = 100_000_000
	amountNAPR := uint64(math.Round(req.AmountAPR * nAPRPerAPR))
	if amountNAPR == 0 {
		writeJSONError(w, http.StatusBadRequest, "amount_apr too small: rounds to 0 nAPRO")
		return
	}

	// Admin mints are scheduled into the next produced block so BuildMintTx
	// runs with the REAL inclusion height (mint_pub = spend_pub + height*G).
	// The legacy height=0 mempool path gave every mint to one address the
	// same one-time pub — and the same key image — so one spent/phantom
	// key-image entry permanently blocked all future mints to that address.
	if s.mintScheduler == nil {
		writeJSONError(w, http.StatusServiceUnavailable,
			"admin mint unavailable: this node is not an active validator (mint scheduler not wired)")
		return
	}
	txHashHex, mintHeight, err := s.mintScheduler(req.IdempotencyKey, req.Address, amountNAPR, adminMintWaitTimeout)
	if err != nil {
		s.log.Error("admin mint: schedule failed", "err", err)
		writeJSONError(w, http.StatusServiceUnavailable, "schedule mint: "+err.Error())
		return
	}

	// Compute the deterministic blind used in the commitment so the caller
	// can store it and always recover the spend path without relying on the
	// blind being re-derived from a potentially different algorithm later.
	_, spendPub, _, err := crypto.DecodeAddress(crypto.Address(req.Address))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "decode address for blind: "+err.Error())
		return
	}
	// Scheduled mints are built at the block's real height (mintHeight > 0),
	// where BuildMintTx derives the commitment blind with
	// DeterministicMintBlindV2 (includes height). Returning the legacy V1
	// blind here would give the caller a blind that does NOT match the
	// on-chain commitment, making the UTXO unspendable from stored data.
	var mintBlind crypto.BlindFactor
	if mintHeight > 0 {
		mintBlind, err = crypto.DeterministicMintBlindV2(spendPub, amountNAPR, mintHeight)
	} else {
		mintBlind, err = crypto.LegacyMintBlind(spendPub, amountNAPR)
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "compute mint blind: "+err.Error())
		return
	}
	blindHex := fmt.Sprintf("%x", mintBlind[:])

	s.log.Info("admin mint committed",
		"address", req.Address, "amount_apr", req.AmountAPR,
		"tx_hash", txHashHex, "height", mintHeight)

	writeJSON(w, http.StatusCreated, mintResponse{
		TxHash:     txHashHex,
		AmountAPR:  req.AmountAPR,
		AmountNAPR: strconv.FormatUint(amountNAPR, 10),
		Address:    req.Address,
		BlindHex:   blindHex,
		Height:     mintHeight,
	})
}

// ─── GET /api/v1/network/mempool (Task #435) ─────────────────────────────────
//
// Returns live mempool metrics: pending transaction count, total bytes in the
// pool, and the configured capacity limits.  Operators can poll this endpoint
// to detect congestion or flood conditions without parsing the full stats page.

func (s *Server) restMempoolMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}

	count := s.mempool.Count()
	totalBytes := s.mempool.TotalBytes()
	cfg := s.mempool.MempoolConfig()

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"count":       count,
		"total_bytes": totalBytes,
		"max_size":    cfg.MaxSize,
		"max_bytes":   cfg.MaxBytes,
		"max_tx_size": cfg.MaxTxSize,
	})
}

// restMempoolTransactions returns public pending transaction summaries.
func (s *Server) restMempoolTransactions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	hashes := s.mempool.Hashes()
	txs := make([]TxResponse, 0, len(hashes))
	for _, hash := range hashes {
		tx, ok := s.mempool.Get(hash)
		if !ok {
			continue
		}
		isBurn, burned, burnAddress := txBurnResponseFields(&tx)
		txs = append(txs, TxResponse{
			Hash: fmt.Sprintf("%x", hash[:]), IsCoinbase: tx.IsCoinbase(),
			Inputs: len(tx.Inputs), Outputs: len(tx.Outputs), Fee: tx.Fee,
			Size: tx.Size(), Version: uint8(tx.Version), Pending: true,
			IsBurn: isBurn, BurnedNAPRO: burned, BurnAddress: burnAddress,
		})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"transactions": txs, "count": len(txs)})
}

// utxoMissingReason examines why a UTXO is absent from the active in-memory
// set and returns a human-readable, actionable error string.  Three cases are
// distinguished using the persisted LevelDB UTXO record:
//
//  1. Not in LevelDB at all → the UTXO was never created; the caller supplied
//     a wrong tx hash or output index.
//
//  2. In LevelDB and the originating block height is below the node's prune
//     cursor (light mode only) → the UTXO came from a block whose transaction
//     data was pruned; after a node restart the key-image / burn record may
//     have been lost.  The operator is directed to an archive node.
//
//  3. In LevelDB but the block is not pruned → the UTXO was already spent or
//     burned by a prior stake deposit.
//
// If the block store is not wired a generic "not found in active set" message
// is returned rather than guessing.
func (s *Server) utxoMissingReason(txHash crypto.Hash32, outIdx uint32) string {
	prefix := fmt.Sprintf("burn UTXO %x…:%d", txHash[:4], outIdx)

	if s.blockStore == nil {
		return prefix + " not found in active set"
	}

	su, err := s.blockStore.GetUTXO(txHash, outIdx)
	if err != nil || su == nil {
		// Never persisted → the caller supplied a non-existent reference.
		return prefix + " does not exist (unknown tx hash or output index)"
	}

	// UTXO exists in LevelDB.  Check whether its originating block was pruned.
	if s.pruningMode == "light" {
		cursorBytes, cerr := s.blockStore.GetMeta("prune_cursor")
		if cerr == nil && len(cursorBytes) == 8 {
			pruneBelow := binary.LittleEndian.Uint64(cursorBytes)
			if su.BlockHeight < pruneBelow {
				return fmt.Sprintf(
					"%s originated at block %d whose transaction data has been pruned "+
						"(this node runs in light-pruning mode, pruned up to block %d); "+
						"connect to an archive node or acquire a UTXO from a more "+
						"recent block to stake",
					prefix, su.BlockHeight, pruneBelow)
			}
		}
	}

	// Block is not pruned: the UTXO was already spent or burned by a prior
	// transaction (e.g. an earlier stake deposit).
	return fmt.Sprintf(
		"%s was already spent or burned (originated at block %d, "+
			"no longer in the active UTXO set)",
		prefix, su.BlockHeight)
}

func (s *Server) restStakeBroadcast(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var req stakeBroadcastRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	extraBytes, err := hex.DecodeString(req.TxExtraHex)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "tx_extra_hex is not valid hex: "+err.Error())
		return
	}
	collateralMigration := core.IsStakeCollateralMigrationExtraV1(extraBytes)
	if len(extraBytes) != core.StakePayloadSizeV2 &&
		len(extraBytes) != core.StakePayloadSizeV4 &&
		len(extraBytes) != core.StakeWithdrawalPayloadSizeV2 &&
		!collateralMigration {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("unsupported stake payload length %d", len(extraBytes)))
		return
	}

	// ── Pre-flight UTXO existence + commitment check ──────────────────────────
	// Decode the payload to extract the burn UTXO reference and blinding factor,
	// then verify the UTXO exists and that Commit(amount, blind) matches its
	// on-chain AmountCommit before handing the tx to the mempool.  A missing
	// UTXO in light-pruning mode produces a descriptive error rather than a
	// generic rejection.  A commitment mismatch is rejected with 422 so the
	// caller receives a structured error instead of the tx being silently queued.
	_, _, broadcastAmount, _, burnTxHash, burnOutIdx, broadcastBlind, decodeErr := core.DecodeStakeExtraV2(extraBytes)
	if decodeErr == nil {
		broadcastUTXO := s.utxos.Get(burnTxHash, burnOutIdx)
		if broadcastUTXO == nil {
			writeJSONError(w, http.StatusUnprocessableEntity,
				s.utxoMissingReason(burnTxHash, burnOutIdx))
			return
		}
		// Pre-mempool commitment check: Commit(amount, blind) must equal the UTXO's AmountCommit.
		broadcastCommit, broadcastCommitErr := crypto.Commit(broadcastAmount, broadcastBlind)
		if broadcastCommitErr != nil {
			writeJSONError(w, http.StatusBadRequest, "commitment computation failed: "+broadcastCommitErr.Error())
			return
		}
		if broadcastCommit != broadcastUTXO.AmountCommit {
			writeJSONError(w, http.StatusUnprocessableEntity,
				fmt.Sprintf("commitment mismatch: Commit(amount=%d, blind) does not equal the UTXO's on-chain AmountCommit — the declared amount or blinding factor is incorrect", broadcastAmount))
			return
		}
	}

	tx := core.Transaction{
		Version: core.TxVersionStake,
		Extra:   extraBytes,
	}
	var broadcast func(*core.Transaction)
	// V4 deposits require canonical ownership/spentness and activation checks.
	// Keep this fail-closed even on servers without a mempool admission callback.
	if len(extraBytes) == core.StakePayloadSizeV4 ||
		len(extraBytes) == core.StakeWithdrawalPayloadSizeV2 || collateralMigration {
		if s.registry == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "validator registry unavailable")
			return
		}
		nextHeight := s.chain.Height()
		if nextHeight < ^uint64(0) {
			nextHeight++
		}
		if err := s.registry.ValidateBlockStakeTxs([]core.Transaction{tx}, nextHeight); err != nil {
			writeJSONError(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
	}
	if len(extraBytes) == core.StakePayloadSizeV4 || collateralMigration {
		s.broadcastTxMu.RLock()
		broadcast = s.broadcastTxFn
		s.broadcastTxMu.RUnlock()
		if broadcast == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "P2P transaction broadcaster is not ready")
			return
		}
	}
	if err := s.mempool.Add(tx); err != nil {
		writeJSONError(w, http.StatusBadRequest, "mempool: "+err.Error())
		return
	}

	txHash := tx.Hash()
	if broadcast != nil {
		s.hub.BroadcastTx(&tx)
		broadcast(&tx)
	}
	txHashHex := fmt.Sprintf("%x", txHash[:])
	s.log.Info("signed stake transaction broadcast", "tx_hash", txHashHex)

	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"tx_hash": txHashHex,
		"status":  "pending",
		"message": "Signed stake transaction submitted to mempool; applied when included in a canonical block",
	})
}

// ─── GET /api/v1/status ───────────────────────────────────────────────────────
//
// Lightweight liveness endpoint used by the systemd watchdog (aperod-node-watchdog.timer).
// Returns 200 {"ok":true,"height":N} as long as the HTTP server is responsive.
// No authentication required. Exempted from the per-IP rate-limit bucket — see
// rateLimitExempt in middleware.go — so watchdog probes can never be throttled.

func (s *Server) restStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	height := uint64(0)
	if tip := s.chain.Tip(); tip != nil {
		height = tip.Header.Height
	}
	syncing := atomic.LoadInt32(&s.syncing) == 1
	syncingHeight := atomic.LoadUint64(&s.syncingHeight)
	tipHeight := atomic.LoadUint64(&s.tipHeight)
	storeMissing := atomic.LoadUint64(&s.storeMissingBlocks)
	resp := map[string]interface{}{
		"ok":                        true,
		"height":                    height,
		"syncing":                   syncing,
		"next_restart_at":           nil,
		"syncing_height":            syncingHeight,
		"tip_height":                tipHeight,
		"utxo_rebuilding":           atomic.LoadInt32(&s.utxoRebuilding) == 1,
		"startup_rescue":            atomic.LoadInt32(&s.startupRescue) == 1,
		"phantom_ki_count":          atomic.LoadInt64(&s.phantomKICount),
		"store_missing_blocks":      storeMissing,
		"store_missing_first_block": atomic.LoadUint64(&s.storeMissingFirstBlock),
		"store_missing_last_block":  atomic.LoadUint64(&s.storeMissingLastBlock),
		"utxo_store_missing":        atomic.LoadInt64(&s.utxoStoreMissing),
		"burn_address":              crypto.MainnetBurnAddress().String(),
	}
	// This is the local consensus schedule, not a claim about other peers.
	if s.registry != nil {
		resp["stake_key_image_v4_activation_height"] = s.registry.StakeKeyImageV4Activation()
		resp["stake_collateral_migration_v1_activation_height"] = s.registry.StakeCollateralMigrationV1Activation()
	}
	if nextRestartAt := s.nextNightlyRestartAt(time.Now()); nextRestartAt != nil {
		resp["next_restart_at"] = nextRestartAt.UTC().Format(time.RFC3339)
	}
	// Use the live whitelist from the P2P layer when wired; fall back to the
	// startup snapshot so /api/v1/status is never stale after live edits.
	var wl []string
	if s.whitelistGetFn != nil {
		wl = s.whitelistGetFn()
	} else {
		wl = s.peerWhitelist
	}
	if len(wl) > 0 {
		resp["peer_whitelist"] = wl
	}
	// Staking pool status — included only when the pool feature is enabled.
	if s.stakingPoolFn != nil {
		remaining, init, mode := s.stakingPoolFn()
		if init > 0 {
			resp["staking_pool_remaining_napro"] = strconv.FormatUint(remaining, 10)
			resp["staking_pool_init_napro"] = strconv.FormatUint(init, 10)
			resp["reward_mode"] = mode
		}
	}
	// Snapshot status — lets the API server monitor snapshot freshness without
	// hitting the filesystem.  last_snapshot_saved_at is a Unix timestamp (seconds);
	// last_snapshot_error is non-empty only when the most recent save failed.
	s.snapshotMu.Lock()
	snapH := s.lastSnapshotHeight
	snapAt := s.lastSnapshotSavedAt
	snapErr := s.lastSnapshotErrStr
	snapDurMs := s.lastSnapshotSaveDurMs
	snapTimeout := s.lastSnapshotTimeoutSec
	snapFromPrevious := s.snapshotTimingFromPrevious
	startupSnapReason := s.startupSnapshotReason
	startupSnapTip := s.startupSnapshotTipHeight
	startupSnapErr := s.startupSnapshotErrStr
	s.snapshotMu.Unlock()
	resp["last_snapshot_height"] = snapH
	if !snapAt.IsZero() {
		resp["last_snapshot_saved_at"] = snapAt.Unix()
	}
	if snapErr != "" {
		resp["last_snapshot_error"] = snapErr
	}
	if startupSnapReason != "" {
		resp["startup_reason"] = startupSnapReason
		resp["startup_tip_height"] = startupSnapTip
		resp["snapshot_startup_reason"] = startupSnapReason
		resp["snapshot_startup_tip_height"] = startupSnapTip
		if startupSnapErr != "" {
			resp["startup_error"] = startupSnapErr
			resp["snapshot_startup_error"] = startupSnapErr
		}
	}
	resp["startup_id"] = s.startupID
	// Expose snapshot timing so the Admin Panel can display the timeout-ratio
	// risk indicator without requiring log access.
	if snapDurMs > 0 {
		resp["snapshot_save_duration_ms"] = snapDurMs
		if snapTimeout > 0 {
			ratio := float64(snapDurMs) / 1000.0 / snapTimeout * 100.0
			// Round to one decimal place for readability.
			resp["snapshot_timeout_sec"] = snapTimeout
			resp["snapshot_ratio_pct"] = math.Round(ratio*10) / 10
		}
		// Flag when the timing data was restored from the previous shutdown's
		// LevelDB metadata — the current process has not yet written its own
		// snapshot, so the values reflect the prior run.
		if snapFromPrevious {
			resp["snapshot_timing_from_previous_shutdown"] = true
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// ─── GET /api/v1/network/p2p-config ──────────────────────────────────────────
//
// Returns current live P2P tuning parameters (keepalive_interval_secs).
//
// POST /api/v1/network/p2p-config
//
// Accepts { keepalive_interval_secs: <int> } and updates the live interval
// without restarting the node.  Valid range: [1, 15] seconds.

// p2pConfigRequest is the JSON body for POST /api/v1/network/p2p-config.
// All fields are optional pointers so operators can update the keepalive
// interval and the wrong-fork ban parameters independently (Task #1922).
// The three ban fields must be supplied together when any is present.
type p2pConfigRequest struct {
	KeepaliveIntervalSecs   *int    `json:"keepalive_interval_secs"`
	BadBlockBanThreshold    *int    `json:"bad_block_ban_threshold"`
	BadBlockBanDurationSecs *int64  `json:"bad_block_ban_duration_secs"`
	BadBlockHeightLead      *uint64 `json:"bad_block_height_lead"`
}

func (s *Server) restNetworkP2PConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if s.p2pKeepaliveGetFn == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "P2P layer not running")
			return
		}
		d := s.p2pKeepaliveGetFn()
		// Prefer LIVE ban values (Task #1922) over the static node.yaml
		// snapshot when the getter is wired.
		banThreshold := s.p2pBadBlockBanThreshold
		banDurationSecs := s.p2pBadBlockBanDurationSecs
		banHeightLead := s.p2pBadBlockHeightLead
		if s.p2pBanGetFn != nil {
			th, dur, lead := s.p2pBanGetFn()
			banThreshold = th
			banDurationSecs = int64(dur.Seconds())
			banHeightLead = lead
		}
		resp := map[string]interface{}{
			"keepalive_interval_secs":     int(d.Seconds()),
			"bad_block_ban_threshold":     banThreshold,
			"bad_block_ban_duration_secs": banDurationSecs,
			"bad_block_height_lead":       banHeightLead,
		}
		// Task #1910 — report the persisted node.yaml value alongside the
		// live value so operators can see when they differ (i.e. a tuned
		// interval that would NOT survive a restart).
		if s.p2pKeepaliveYAMLFn != nil {
			if yd, err := s.p2pKeepaliveYAMLFn(); err == nil {
				resp["keepalive_interval_yaml_secs"] = int(yd.Seconds())
				resp["keepalive_persisted"] = int(yd.Seconds()) == int(d.Seconds())
			}
		}
		writeJSON(w, http.StatusOK, resp)

	case http.MethodPost:
		var req p2pConfigRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
		anyBan := req.BadBlockBanThreshold != nil || req.BadBlockBanDurationSecs != nil || req.BadBlockHeightLead != nil
		if req.KeepaliveIntervalSecs == nil && !anyBan {
			writeJSONError(w, http.StatusBadRequest, "no fields to update: provide keepalive_interval_secs and/or the three bad_block_* fields")
			return
		}
		// Validate ban-field completeness BEFORE applying anything so the
		// update is all-or-nothing.
		if anyBan && (req.BadBlockBanThreshold == nil || req.BadBlockBanDurationSecs == nil || req.BadBlockHeightLead == nil) {
			writeJSONError(w, http.StatusBadRequest, "bad_block_ban_threshold, bad_block_ban_duration_secs and bad_block_height_lead must be provided together")
			return
		}
		if req.KeepaliveIntervalSecs != nil && s.p2pKeepaliveSetFn == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "P2P layer not running")
			return
		}
		if anyBan && s.p2pBanSetFn == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "P2P layer not running")
			return
		}
		resp := map[string]interface{}{}
		if req.KeepaliveIntervalSecs != nil {
			d := time.Duration(*req.KeepaliveIntervalSecs) * time.Second
			if err := s.p2pKeepaliveSetFn(d); err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			// Task #1910 — persist the new interval to node.yaml (atomic
			// tmp+rename) so it survives a node restart.  A persistence
			// failure does NOT roll back the live update; it is reported to
			// the caller via persisted:false + persist_error instead.
			resp["message"] = "keepalive_interval updated"
			resp["keepalive_interval_secs"] = *req.KeepaliveIntervalSecs
			if s.p2pKeepalivePersistFn != nil {
				if err := s.p2pKeepalivePersistFn(d); err != nil {
					resp["persisted"] = false
					resp["persist_error"] = err.Error()
				} else {
					resp["persisted"] = true
				}
			} else {
				resp["persisted"] = false
			}
		}
		// Task #1922 — live wrong-fork ban tuning.  Validation of the
		// individual value ranges happens inside p2p.Host.SetBanConfig.
		if anyBan {
			if *req.BadBlockBanDurationSecs <= 0 {
				writeJSONError(w, http.StatusBadRequest, "bad_block_ban_duration_secs must be positive")
				return
			}
			dur := time.Duration(*req.BadBlockBanDurationSecs) * time.Second
			if err := s.p2pBanSetFn(*req.BadBlockBanThreshold, dur, *req.BadBlockHeightLead); err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			if _, ok := resp["message"]; ok {
				resp["message"] = "keepalive_interval and ban config updated"
			} else {
				resp["message"] = "ban config updated"
			}
			resp["bad_block_ban_threshold"] = *req.BadBlockBanThreshold
			resp["bad_block_ban_duration_secs"] = *req.BadBlockBanDurationSecs
			resp["bad_block_height_lead"] = *req.BadBlockHeightLead
		}
		writeJSON(w, http.StatusOK, resp)

	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

// ─── GET /api/v1/admin/utxo-audit ────────────────────────────────────────────

// UTXOAuditMismatch describes one u/ store entry whose fields diverge from the
// authoritative output data in the raw block store.
type UTXOAuditMismatch struct {
	TxHash      string `json:"tx_hash"`
	OutputIndex uint32 `json:"output_index"`
	Height      uint64 `json:"height"`
	StoreCommit string `json:"store_commit"`
	BlockCommit string `json:"block_commit"`
}

// UTXOAuditResult holds the outcome of one background UTXO-store audit cycle.
// Produced by the audit goroutine in cmd/node/main.go and pushed here via
// SetUTXOAuditResult so /api/v1/admin/utxo-audit can expose it to the
// Node.js api-server monitor (which fires the Telegram alert on mismatches>0).
type UTXOAuditResult struct {
	CompletedAt          time.Time           `json:"completed_at"`
	DurationMs           int64               `json:"duration_ms"`
	TipHeight            uint64              `json:"tip_height"`
	SampledChecked       int                 `json:"sampled_checked"`        // random unspent u/ entries verified this cycle
	RecentBlocksChecked  uint64              `json:"recent_blocks_checked"`  // recent blocks fully verified this cycle
	RecentOutputsChecked int                 `json:"recent_outputs_checked"` // outputs verified inside those recent blocks
	Mismatches           int                 `json:"mismatches"`             // total divergent entries found (sampled + recent)
	Skipped              int                 `json:"skipped"`                // entries that could not be verified (pruned/unreadable blocks)
	Error                string              `json:"error,omitempty"`        // first non-fatal error encountered, if any
	MismatchDetails      []UTXOAuditMismatch `json:"mismatch_details,omitempty"`
}

// SetUTXOAuditResult stores the latest background audit outcome.
// Called by the audit goroutine in cmd/node after every cycle.
func (s *Server) SetUTXOAuditResult(res *UTXOAuditResult) {
	s.utxoAuditMu.Lock()
	s.utxoAudit = res
	s.utxoAuditMu.Unlock()
}

// UTXOAuditResultSnapshot returns the latest stored audit result (nil when no
// cycle has completed yet).
func (s *Server) UTXOAuditResultSnapshot() *UTXOAuditResult {
	s.utxoAuditMu.Lock()
	defer s.utxoAuditMu.Unlock()
	return s.utxoAudit
}

// restAdminUTXOAudit returns the outcome of the most recent background
// UTXO-store integrity audit.  Local-only (wrapped in localOnly()): consumed by
// the Node.js api-server monitor which alerts admins in Telegram when
// mismatches>0 — catching store/blockchain divergence before a withdrawal
// fails with the wrong commitment.
func (s *Server) restAdminUTXOAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	res := s.UTXOAuditResultSnapshot()
	if res == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status": "pending",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "ok",
		"audit":  res,
	})
}
