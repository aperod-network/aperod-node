// SPDX-License-Identifier: Apache-2.0
// Copyright (c) web3 Aperod APRO team

package consensus

import (
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/aperod/aperod/core"
	"github.com/aperod/aperod/crypto"
	"github.com/aperod/aperod/lpod"
	"github.com/aperod/aperod/store"
)

func lpodStakeOperation(tx *core.Transaction) (core.StakeAction, crypto.ValidatorPubKey, uint64, bool, error) {
	if tx == nil || !tx.IsStake() {
		return 0, nil, 0, false, nil
	}
	switch len(tx.Extra) {
	case core.StakePayloadSize:
		action, pub, amount, _, err := core.DecodeStakeExtra(tx.Extra)
		return action, pub, amount, true, err
	case core.StakeWithdrawalPayloadSizeV2:
		a, err := core.DecodeStakeWithdrawalExtraV2(tx.Extra)
		return a.Action, a.PubKey, a.Amount, true, err
	default:
		return 0, nil, 0, false, nil // deposit payload
	}
}

func (e *Engine) lpodActive(height uint64) bool {
	return e.cfg.LPoDMigration != nil && height >= e.cfg.LPoDMigration.Height
}

func (e *Engine) lpodDailyActive(height uint64) bool {
	return e.cfg.LPoDDailyUpgradeHeight > 0 && height >= e.cfg.LPoDDailyUpgradeHeight
}

func (e *Engine) lpodValidatorDailyActive(height uint64) bool {
	return e.cfg.LPoDValidatorDailyUpgradeHeight > 0 &&
		height >= e.cfg.LPoDValidatorDailyUpgradeHeight
}

// ValidateLPoDRewardProfile checks the local parameters required by an LPoD
// migration. Use the same check at preflight and at block validation.
func (cfg Config) ValidateLPoDRewardProfile(migrationHeight uint64) error {
	if cfg.GuardianFundActivationHeight != 0 || cfg.RewardAuthorizationActivationHeight == 0 ||
		cfg.RewardAuthorizationActivationHeight > migrationHeight || cfg.StakingPoolNAPR != 2_000_000_000*lpod.Unit ||
		(cfg.BlockRewardNAPR != 0 && cfg.BlockRewardNAPR != 3*lpod.Unit) ||
		(cfg.TailRewardNAPR != 0 && cfg.TailRewardNAPR != lpod.Unit) {
		return fmt.Errorf("lpod: incompatible legacy reward schedule or Guardian allocation (check staking_pool_napro, block_reward_napro, tail_reward_napro, reward_authorization_activation_height and guardian_fund_activation_height)")
	}
	return nil
}

func (e *Engine) prepareLPoD(block *core.Block, leader crypto.Address) (*store.LPoDSettlement, *store.LPoDCheckpoint, []lpod.Payment, error) {
	height := block.Header.Height
	if !e.lpodActive(height) {
		return nil, nil, nil, nil
	}
	m := e.cfg.LPoDMigration
	if e.cfg.LPoDDailyUpgradeHeight > 0 && e.cfg.LPoDDailyUpgradeHeight < m.Height {
		return nil, nil, nil, fmt.Errorf("lpod: daily upgrade height precedes the position migration")
	}
	if e.cfg.LPoDValidatorDailyUpgradeHeight > 0 &&
		e.cfg.LPoDValidatorDailyUpgradeHeight < m.Height {
		return nil, nil, nil, fmt.Errorf("lpod: validator daily upgrade height precedes the position migration")
	}
	if e.cfg.Store == nil || e.cfg.OnCanonicalBlock == nil || e.cfg.Registry == nil {
		return nil, nil, nil, fmt.Errorf("lpod: canonical store, atomic commit and validator registry required")
	}
	if err := e.cfg.ValidateLPoDRewardProfile(m.Height); err != nil {
		return nil, nil, nil, err
	}
	g := e.chain.Genesis()
	if g == nil || g.Hash() != m.Genesis {
		return nil, nil, nil, fmt.Errorf("lpod: wrong genesis")
	}
	if height == m.Height {
		if m.Root() != m.ReconciliationRoot {
			return nil, nil, nil, fmt.Errorf("lpod: wrong reconciliation commitment")
		}
		if m.Version == 2 || m.Version == 3 {
			if height == 0 {
				return nil, nil, nil, fmt.Errorf("lpod: trusted checkpoint has no activation parent")
			}
			if err := e.requireLPoDParentFinalized(height-1, m.ParentHash); err != nil {
				return nil, nil, nil, err
			}
		}
		if err := e.cfg.Store.CheckLPoDConfig(m); err != nil {
			return nil, nil, nil, err
		}
	}
	r := &store.LPoDSettlement{Parent: block.Header.PrevHash, PositionProtocol: true,
		DailyPayout:                          e.lpodDailyActive(height) || e.lpodValidatorDailyActive(height),
		DailyValidatorPayout:                 e.lpodValidatorDailyActive(height),
		ValidatorDailyPayoutActivationHeight: e.cfg.LPoDValidatorDailyUpgradeHeight,
		Timestamp:                            block.Header.Timestamp,
		GenesisVestingActivationHeight:       e.cfg.GenesisVestingActivationHeight,
		GenesisVestingFunding:                e.cfg.GenesisVestingFunding,
		Proposer:                             block.Header.ValidatorPub.Hex(), Leader: leader, Stake: map[string]store.LPoDValidatorStake{},
		PreviousStake:      map[string]store.LPoDValidatorStake{},
		AuditPreviousStake: map[string]store.LPoDValidatorStake{},
		AuditStake:         map[string]store.LPoDValidatorStake{}}
	// TakeSnapshot returns an independent deep copy, including seeded entries
	// and the dynamic minimum. Keep it before projecting any stake operation in
	// this block; this evidence is optional and never affects consensus hashes.
	registryBefore := e.cfg.Registry.TakeSnapshot()
	if height == e.cfg.GenesisVestingActivationHeight && height > 0 {
		if err := e.requireLPoDParentFinalized(height-1, block.Header.PrevHash); err != nil {
			return nil, nil, nil, err
		}
	}
	r.RegistryBefore = &registryBefore
	if height == m.Height {
		r.Migration = m
	}
	start := 0
	if leader == "" {
		if len(block.Txs) < 2 {
			return nil, nil, nil, fmt.Errorf("lpod: missing payout and checkpoint")
		}
		auth, err := block.Txs[0].LPoDPayoutAuthorization()
		if err != nil {
			return nil, nil, nil, err
		}
		r.Leader = auth.Leader
		start = 2
	}
	if _, _, _, err := crypto.DecodeAddress(r.Leader); err != nil {
		return nil, nil, nil, err
	}
	vaults := map[string]bool{r.Proposer: true}
	before, err := e.cfg.Store.LoadLPoDCheckpoint()
	if err != nil {
		return nil, nil, nil, err
	}
	if before != nil && (before.Allocation == nil || before.Allocation.ReconciliationRoot != m.ReconciliationRoot ||
		before.Allocation.FundingHeight != m.Height) {
		return nil, nil, nil, fmt.Errorf("lpod: configuration differs from funded fork")
	}
	if before != nil {
		for _, p := range before.Positions {
			vaults[hex.EncodeToString(p.Deposit.Vault[:])] = true
		}
	}
	for i := start; i < len(block.Txs); i++ {
		tx := block.Txs[i]
		if (tx.IsCoinbase() && !tx.IsStake()) || tx.IsGuardianFund() || tx.IsLPoD() || tx.IsLPoDPayout() {
			return nil, nil, nil, fmt.Errorf("lpod: extra mint or protocol payout")
		}
		if tx.IsLPoDPosition() {
			a, err := tx.LPoDPositionAction()
			if err != nil {
				return nil, nil, nil, err
			}
			vaults[hex.EncodeToString(a.Vault[:])] = true
			if e.txVerifier == nil || e.utxos == nil {
				return nil, nil, nil, fmt.Errorf("lpod: position input verifier unavailable")
			}
			if err := e.txVerifier.VerifyTxAtHeight(&tx, block.Header.Height); err != nil {
				return nil, nil, nil, err
			}
		}
		r.Transactions = append(r.Transactions, tx)
	}
	// Preserve the exact full registry projection for audit replay, including
	// seeded entries. The operational maps intentionally retain the historical
	// non-seeded candidate set so optional evidence cannot change consensus.
	for _, entry := range registryBefore.Validators {
		if entry == nil {
			continue
		}
		id := entry.PubKey.Hex()
		stake := store.LPoDValidatorStake{Amount: entry.StakeNAPR, Active: entry.Status == core.ValidatorActive}
		r.AuditStake[id], r.AuditPreviousStake[id] = stake, stake
		if !entry.Seeded {
			r.Stake[id], r.PreviousStake[id] = stake, stake
			vaults[id] = true
		}
	}
	for id := range vaults {
		raw, err := hex.DecodeString(id)
		if err != nil || len(raw) != 32 {
			return nil, nil, nil, fmt.Errorf("lpod: invalid vault identity")
		}
		entry := registryBefore.Validators[id]
		if entry != nil && !entry.Seeded {
			stake := store.LPoDValidatorStake{Amount: entry.StakeNAPR, Active: entry.Status == core.ValidatorActive}
			r.Stake[id], r.PreviousStake[id] = stake, stake
		}
	}
	// Stake operations become canonical in this block. Reflect their resulting
	// eligibility in LPoD before previewing routes, while retaining the prior
	// snapshot for this block's already-earned accrual and source ranking.
	adjustWithdrawal := func(stake store.LPoDValidatorStake, action core.StakeAction, amount uint64) (store.LPoDValidatorStake, error) {
		switch action {
		case core.StakeWithdraw:
			stake.Active = false
		case core.StakePartialWithdraw:
			if amount > stake.Amount {
				return stake, fmt.Errorf("lpod: invalid validator stake transition")
			}
			stake.Amount -= amount
			if stake.Amount < core.MinStakeNAPR {
				stake.Active = false
			}
		}
		return stake, nil
	}
	for i := start; i < len(block.Txs); i++ {
		tx := &block.Txs[i]
		action, pub, amount, withdrawal, err := lpodStakeOperation(tx)
		if err != nil {
			return nil, nil, nil, err
		}
		if !withdrawal {
			continue
		}
		if action != core.StakeWithdraw && action != core.StakePartialWithdraw {
			continue
		}
		id := pub.Hex()
		auditStake, found := r.AuditStake[id]
		if !found {
			continue
		}
		auditStake, err = adjustWithdrawal(auditStake, action, amount)
		if err != nil {
			return nil, nil, nil, err
		}
		r.AuditStake[id] = auditStake
		stake, found := r.Stake[id]
		if !found {
			continue
		}
		stake, err = adjustWithdrawal(stake, action, amount)
		if err != nil {
			return nil, nil, nil, err
		}
		r.Stake[id] = stake
	}
	c, payments, err := e.cfg.Store.PreviewLPoD(height, r)
	return r, c, payments, err
}

// requireLPoDParentFinalized uses only consensus-restored/live finality state,
// whose entries come from verified quorum certificates. A matching tip hash or
// height alone is never evidence of finality.
func (e *Engine) requireLPoDParentFinalized(height uint64, hash crypto.Hash32) error {
	if !e.IsFinalizedHash(height, hash) {
		return fmt.Errorf("lpod: trusted checkpoint requires a finalized canonical activation parent")
	}
	return nil
}

// Pre-screen stateful position requests without re-running O(n²) cryptographic
// verification. The producer's normal verifier has already authenticated every
// payload. Invalid/stale operations are evicted individually, not allowed to
// stall blocks or discard other users' valid deposits.
func (e *Engine) filterLPoDPositions(txs []core.Transaction, height uint64) ([]core.Transaction, error) {
	positions := map[string]store.LPoDPosition{}
	totals := map[string]uint64{}
	if e.lpodActive(height) {
		if e.cfg.Store == nil || e.cfg.Registry == nil {
			return nil, fmt.Errorf("lpod: position state unavailable")
		}
		c, err := e.cfg.Store.LoadLPoDCheckpoint()
		if err != nil {
			return nil, err
		}
		if c != nil {
			for id, p := range c.Positions {
				if p.Returned && p.Due == 0 && p.PendingDue == 0 {
					continue
				}
				positions[id] = p
				if p.UnlockHeight == 0 {
					effective := store.LPoDEffectiveVault(p)
					principal, err := store.LPoDPositionPrincipal(p)
					if err != nil || principal < p.Withdrawn ||
						principal-p.Withdrawn > ^uint64(0)-totals[hex.EncodeToString(effective[:])] {
						return nil, fmt.Errorf("lpod: invalid position principal in mempool filter")
					}
					totals[hex.EncodeToString(effective[:])] += principal - p.Withdrawn
				}
			}
		}
	}
	out := make([]core.Transaction, 0, len(txs))
	exiting := map[string]bool{}
	for i := range txs {
		tx := &txs[i]
		action, pub, _, withdrawal, err := lpodStakeOperation(tx)
		if err != nil || !withdrawal {
			continue
		}
		if action == core.StakeWithdraw {
			exiting[pub.Hex()] = true
		}
	}
	for _, tx := range txs {
		if !tx.IsLPoDPosition() {
			out = append(out, tx)
			continue
		}
		valid := e.lpodActive(height)
		if tx.Version == core.TxVersionLPoDTopUp && !e.lpodDailyActive(height) {
			valid = false
		}
		var a core.LPoDPositionAction
		if tx.Version == core.TxVersionLPoDRecovery {
			recovery, err := core.DecodeLPoDRecoveryExtra(tx.Extra)
			if err != nil || e.cfg.LPoDRecoveryActivationHeight == 0 ||
				height < e.cfg.LPoDRecoveryActivationHeight {
				valid = false
			} else {
				a = recovery.Withdrawal
			}
		} else if json.Unmarshal(tx.Extra, &a) != nil {
			valid = false
		}
		id, v := hex.EncodeToString(a.PositionID[:]), hex.EncodeToString(a.Vault[:])
		if valid && a.Genesis != e.cfg.LPoDMigration.Genesis {
			valid = false
		}
		if valid {
			switch a.Action {
			case core.LPoDDeposit:
				_, exists := positions[id]
				stake, found := e.cfg.Registry.GetEntry(crypto.ValidatorPubKey(a.Vault[:]))
				max := 100_000_000 * lpod.Unit
				if exists || len(positions) >= store.LPoDMaxPositions || !found || stake.Seeded ||
					stake.Status != core.ValidatorActive || exiting[v] || stake.StakeNAPR > max || totals[v] > max-stake.StakeNAPR ||
					a.Amount > max-stake.StakeNAPR-totals[v] {
					valid = false
					break
				}
				tier, err := lpod.TierFor(stake.StakeNAPR + totals[v] + a.Amount)
				if err != nil || a.Amount < tier.MinimumDeposit {
					valid = false
					break
				}
				positions[id] = store.LPoDPosition{Deposit: a}
				if a.Amount > ^uint64(0)-totals[v] {
					valid = false
					break
				}
				totals[v] += a.Amount
			case core.LPoDWithdraw:
				p, exists := positions[id]
				amount, err := store.LPoDWithdrawalAmount(p, a)
				if !exists || err != nil {
					valid = false
					break
				}
				p.Nonce++
				p.Withdrawn += amount
				principal, err := store.LPoDPositionPrincipal(p)
				if err != nil {
					valid = false
					break
				}
				p.Returned = p.Withdrawn == principal
				if p.Returned {
					p.UnlockHeight = height
				}
				effective := store.LPoDEffectiveVault(p)
				totals[hex.EncodeToString(effective[:])] -= amount
				positions[id] = p
			case core.LPoDTopUp:
				p, exists := positions[id]
				amount, err := store.LPoDTopUpAmount(p, a)
				if !exists || err != nil {
					valid = false
					break
				}
				effective := store.LPoDEffectiveVault(p)
				effectiveID := hex.EncodeToString(effective[:])
				stake, found := e.cfg.Registry.GetEntry(crypto.ValidatorPubKey(effective[:]))
				max := 100_000_000 * lpod.Unit
				if !found || stake.Seeded || stake.Status != core.ValidatorActive ||
					effectiveID != v || stake.StakeNAPR > max || totals[effectiveID] > max-stake.StakeNAPR ||
					amount > max-stake.StakeNAPR-totals[effectiveID] {
					valid = false
					break
				}
				if _, err := lpod.TierFor(stake.StakeNAPR + totals[effectiveID] + amount); err != nil {
					valid = false
					break
				}
				p.Nonce++
				p.TopUps = append(p.TopUps, a)
				positions[id] = p
				if amount > ^uint64(0)-totals[effectiveID] {
					valid = false
					break
				}
				totals[effectiveID] += amount
			default:
				valid = false
			}
		}
		if !valid {
			e.pool.Remove(tx.Hash())
			e.log.Warn("evicted stale or unauthorized LPoD position request", "tx", tx.Hash(), "height", height)
			continue
		}
		out = append(out, tx)
	}
	return out, nil
}

func (e *Engine) validateLPoD(block *core.Block) error {
	if !e.lpodActive(block.Header.Height) {
		for i := range block.Txs {
			tx := &block.Txs[i]
			if tx.IsLPoD() || tx.IsLPoDPosition() || tx.IsLPoDPayout() {
				return fmt.Errorf("lpod: transaction before activation")
			}
		}
		return nil
	}
	r, c, payments, err := e.prepareLPoD(block, "")
	if err != nil {
		return err
	}
	seen := map[crypto.Point32]bool{}
	for _, tx := range block.Txs {
		for _, out := range tx.Outputs {
			if seen[out.OneTimePub] {
				return fmt.Errorf("lpod: duplicate output key would make payouts unspendable")
			}
			seen[out.OneTimePub] = true
		}
	}
	payout, err := e.cfg.Store.PayoutLPoD(block.Header.Height, r, c, payments)
	if err != nil {
		return err
	}
	want, _ := json.Marshal(payout)
	got, _ := json.Marshal(block.Txs[0])
	if string(want) != string(got) {
		return fmt.Errorf("lpod: payout outputs differ from authenticated entitlement plan")
	}
	digest, err := block.Txs[1].LPoDCheckpointDigest()
	if err != nil || digest != c.Digest() {
		return fmt.Errorf("lpod: invalid position/accounting checkpoint")
	}
	return nil
}

// IsFinalizedHash reports whether the engine recorded this exact height/hash as finalized.
func (e *Engine) IsFinalizedHash(height uint64, hash crypto.Hash32) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lpodFinalizedHashes[height] == hash && hash != (crypto.Hash32{})
}
