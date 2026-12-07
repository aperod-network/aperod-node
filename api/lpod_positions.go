// SPDX-License-Identifier: Apache-2.0
// Copyright (c) web3 Aperod APRO team

package api

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"

	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/lpod"
	"github.com/aperod/aperod/store"
)

// This projection contains public protocol information only. In particular it
// never returns private keys. DepositJSON is the already-public v9 action:
// its deposit opening is disclosed by the protocol itself, not a wallet secret.
type lpodWalletPosition struct {
	ID             string `json:"id"`
	Vault          string `json:"vault"`
	Principal      string `json:"principal_napro"`
	Original       string `json:"original_principal_napro"`
	Returned       string `json:"returned_napro"`
	Due            string `json:"due_napro"`
	PendingDue     string `json:"pending_due_napro"`
	NextPayoutNS   string `json:"next_payout_ns,omitempty"`
	Nonce          string `json:"nonce"`
	DepositJSON    string `json:"deposit_action_json"`
	EffectiveVault string `json:"effective_vault"`
	RouteHeight    string `json:"route_height"`
	AutoReturned   bool   `json:"auto_returned"`
	TopUpCount     int    `json:"top_up_count"`
	Beneficiary    string `json:"beneficiary"`
}

func lpodWalletProjection(c *store.LPoDCheckpoint, address crypto.Address) ([]lpodWalletPosition, uint64, error) {
	rows := make([]lpodWalletPosition, 0)
	var reserved uint64
	for id, p := range c.Positions {
		if p.Deposit.Beneficiary != address && (p.RecoveryBeneficiary == "" || p.RecoveryBeneficiary != address) {
			continue
		}
		principalTotal, err := store.LPoDPositionPrincipal(p)
		if err != nil || p.Withdrawn > principalTotal {
			return nil, 0, fmt.Errorf("invalid principal")
		}
		principal := principalTotal - p.Withdrawn
		if p.Returned {
			principal = 0
		}
		if principal > ^uint64(0)-reserved {
			return nil, 0, fmt.Errorf("principal overflow")
		}
		reserved += principal
		action, err := json.Marshal(p.Deposit)
		if err != nil {
			return nil, 0, err
		}
		effective := store.LPoDEffectiveVault(p)
		rows = append(rows, lpodWalletPosition{
			ID: id, Vault: fmt.Sprintf("%x", effective[:]), EffectiveVault: fmt.Sprintf("%x", effective[:]),
			Principal: strconv.FormatUint(principal, 10), Original: strconv.FormatUint(principalTotal, 10),
			Returned: strconv.FormatUint(p.Withdrawn, 10),
			Due:      strconv.FormatUint(p.Due, 10), Nonce: strconv.FormatUint(p.Nonce, 10),
			PendingDue: strconv.FormatUint(p.PendingDue, 10), NextPayoutNS: strconv.FormatInt(p.NextPayoutNS, 10),
			TopUpCount:  len(p.TopUps),
			DepositJSON: string(action), RouteHeight: strconv.FormatUint(p.RouteHeight, 10), AutoReturned: p.AutoReturned,
			Beneficiary: string(store.LPoDEffectiveBeneficiary(p)),
		})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	return rows, reserved, nil
}

func lpodVaultProjection(c *store.LPoDCheckpoint, vault crypto.Point32) ([]lpodWalletPosition, uint64, error) {
	rows := make([]lpodWalletPosition, 0)
	var total uint64
	for id, p := range c.Positions {
		if store.LPoDEffectiveVault(p) != vault {
			continue
		}
		principalTotal, err := store.LPoDPositionPrincipal(p)
		if err != nil || p.Withdrawn > principalTotal {
			return nil, 0, fmt.Errorf("invalid principal")
		}
		principal := principalTotal - p.Withdrawn
		if p.Returned {
			principal = 0
		}
		if principal > ^uint64(0)-total {
			return nil, 0, fmt.Errorf("principal overflow")
		}
		total += principal
		action, err := json.Marshal(p.Deposit)
		if err != nil {
			return nil, 0, err
		}
		rows = append(rows, lpodWalletPosition{ID: id, Vault: fmt.Sprintf("%x", vault[:]), EffectiveVault: fmt.Sprintf("%x", vault[:]),
			Principal: strconv.FormatUint(principal, 10), Original: strconv.FormatUint(principalTotal, 10),
			Returned: strconv.FormatUint(p.Withdrawn, 10), Due: strconv.FormatUint(p.Due, 10),
			PendingDue: strconv.FormatUint(p.PendingDue, 10), NextPayoutNS: strconv.FormatInt(p.NextPayoutNS, 10),
			TopUpCount: len(p.TopUps), Nonce: strconv.FormatUint(p.Nonce, 10), DepositJSON: string(action), RouteHeight: strconv.FormatUint(p.RouteHeight, 10),
			AutoReturned: p.AutoReturned, Beneficiary: string(store.LPoDEffectiveBeneficiary(p))})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	return rows, total, nil
}

func (s *Server) restLPoDPositions(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Has("snapshot_id") {
		s.restLPoDPositionsSnapshot(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		writeJSONError(w, 405, "GET only")
		return
	}
	address := crypto.Address(r.URL.Query().Get("address"))
	vaultHex := r.URL.Query().Get("vault")
	var vault crypto.Point32
	vaultMode := vaultHex != ""
	if vaultMode {
		b, err := hex.DecodeString(vaultHex)
		if err != nil || len(b) != 32 {
			writeJSONError(w, 400, "valid vault required")
			return
		}
		copy(vault[:], b)
	} else if _, _, _, err := crypto.DecodeAddress(address); err != nil {
		writeJSONError(w, 400, "valid wallet address required")
		return
	}
	out := map[string]interface{}{"version": 1, "state": "disabled", "address": address,
		"reserved_napro": nil, "positions": nil, "checkpoint_hash": nil, "finalized_height": nil,
		"wallet_mutations_supported": false, "daily_payout_version": 0, "daily_topups_supported": false}
	defer func() { writeJSON(w, 200, out) }()
	if s.lpodMigration == nil {
		return
	}
	out["state"] = "unavailable"
	if s.blockStore == nil {
		return
	}
	hash, height, err := s.blockStore.GetTip()
	if err != nil {
		return
	}
	c, err := s.blockStore.LoadLPoDCheckpointAt(hash)
	if err != nil {
		return
	}
	if c == nil || c.Allocation == nil {
		out["state"] = "pending"
		return
	}
	a := c.Allocation
	if a.Genesis != s.lpodMigration.Genesis || a.ReconciliationRoot != s.lpodMigration.ReconciliationRoot ||
		a.FundingHeight != s.lpodMigration.Height || c.State.LastHeight != height {
		return
	}
	if s.lpodFinalized == nil || !s.lpodFinalized(height, hash) {
		out["state"] = "pending"
		return
	}
	var rows []lpodWalletPosition
	var total uint64
	if vaultMode {
		rows, total, err = lpodVaultProjection(c, vault)
		out["vault"] = vaultHex
	} else {
		rows, total, err = lpodWalletProjection(c, address)
	}
	if err != nil {
		return
	}
	vaults := make([]map[string]interface{}, 0)
	guardianTotals, totalsErr := c.LPoDEffectiveGuardianTotals()
	if totalsErr != nil {
		return
	}
	if s.registry != nil {
		for _, pub := range s.registry.GetActiveValidators() {
			entry, ok := s.registry.GetEntry(pub)
			if !ok || entry.Seeded {
				continue
			}
			total := entry.StakeNAPR
			n := guardianTotals[pub.Hex()]
			if n > ^uint64(0)-total {
				return
			}
			total += n
			tier, err := lpod.TierFor(total)
			if err != nil {
				continue
			}
			vaults = append(vaults, map[string]interface{}{"id": pub.Hex(), "total_napro": strconv.FormatUint(total, 10),
				"minimum_napro": strconv.FormatUint(tier.MinimumDeposit, 10), "apr_percent": tier.APRPercent, "leader_percent": tier.LeaderPercent})
		}
	}
	after, h, err := s.blockStore.GetTip()
	if err != nil || after != hash || h != height {
		return
	}
	out["state"] = "active"
	out["wallet_mutations_supported"] = true
	out["daily_payout_version"] = c.DailyPayoutVersion
	out["daily_topups_supported"] = c.DailyPayoutVersion > 0
	out["chain_anchor"] = fmt.Sprintf("%x", a.Genesis[:])
	out["vaults"] = vaults
	out["positions"] = rows
	out["reserved_napro"] = strconv.FormatUint(total, 10)
	out["checkpoint_hash"] = fmt.Sprintf("%x", hash[:])
	out["finalized_height"] = height
	out["position_lifecycle_version"] = a.PositionLifecycleVersion
}

func (s *Server) restLPoDPositionsSnapshot(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	address, err := validSnapshotAddress(r.URL.Query().Get("address"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "valid wallet address required")
		return
	}
	lease := s.acquireWalletSnapshot(w, r.URL.Query().Get("snapshot_id"), address)
	if lease == nil {
		return
	}
	defer lease.Release()

	checkpoint := lease.entry.checkpoint
	rows, reserved, err := lpodWalletProjection(checkpoint, address)
	if err != nil {
		writeWalletSnapshotError(w, http.StatusInternalServerError, "SNAPSHOT_QUERY_FAILED", err.Error())
		return
	}
	allocation := checkpoint.Allocation
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"version": 1, "state": "active", "address": address,
		"reserved_napro": strconv.FormatUint(reserved, 10), "positions": rows,
		"checkpoint_hash":   fmt.Sprintf("%x", lease.entry.hash[:]),
		"checkpoint_height": lease.entry.height, "finalized_height": lease.entry.height,
		"snapshot_id": lease.entry.id, "chain_anchor": fmt.Sprintf("%x", allocation.Genesis[:]),
		"wallet_mutations_supported": true,
		"position_lifecycle_version": allocation.PositionLifecycleVersion,
	})
}
