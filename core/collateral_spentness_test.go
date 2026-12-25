package core

import (
	"strings"
	"testing"

	"github.com/aperod/aperod/crypto"
)

type collateralRingStore struct{ members map[crypto.Point32]*UTXO }

func (s collateralRingStore) LookupRingMember(pub crypto.Point32) (*UTXO, error) {
	return cloneUTXO(s.members[pub]), nil
}
func (s collateralRingStore) SampleRingMembers(int, map[crypto.Point32]bool) ([]DecoyUTXO, error) {
	return nil, nil
}

// A migrated and slashed source output must never become spendable again.
func TestMigratedCollateralCannotBeSpentAfterSlash(t *testing.T) {
	amount := uint64(MinStakeNAPR)
	genesis, _, _, owner, owned, migration, proof, registry, utxos :=
		makeSlashSettlementFixture(t, []uint64{amount})
	image := migration.Lots[0].OwnerKeyImage
	source := owned[0].UTXO
	utxos.ringMembers = collateralRingStore{map[crypto.Point32]*UTXO{source.OneTimePub: &source}}

	assertSpent := func(stage string) {
		t.Helper()
		if spent, err := utxos.HasSpentKeyImage(image); err != nil || !spent {
			t.Fatalf("%s: source key image spent=%v err=%v", stage, spent, err)
		}
	}
	assertSpent("after migration")

	entry, _ := registry.GetEntry(migration.PubKey)
	txs, err := BuildStakeSlashSettlementTxsV1(genesis, proof, &entry, utxos)
	if err != nil {
		t.Fatal(err)
	}
	rollback, err := registry.ApplyBlockStakeTxs(txs, 13)
	if err != nil {
		t.Fatal(err)
	}
	assertSpent("after slash")
	rollback()
	assertSpent("after slash rollback") // migration is still canonical
	if _, err := registry.ApplyBlockStakeTxs(txs, 13); err != nil {
		t.Fatal(err)
	}

	decoys := make([]DecoyUTXO, crypto.RingSize-1)
	for i := range decoys {
		keys, err := crypto.GenerateWalletKeys()
		if err != nil {
			t.Fatal(err)
		}
		blind, err := crypto.NewBlindFactor()
		if err != nil {
			t.Fatal(err)
		}
		commit, err := crypto.Commit(uint64(10_000+i), blind)
		if err != nil {
			t.Fatal(err)
		}
		utxos.Add(&UTXO{TxHash: crypto.HashBytes([]byte("decoy"), []byte{byte(i)}),
			OneTimePub: keys.Spend.Public, TxPubKey: keys.View.Public, AmountCommit: commit, BlockHeight: 2})
		decoys[i] = DecoyUTXO{OneTimePub: keys.Spend.Public, AmountCommit: commit}
	}
	address := crypto.AddressFromKeys(crypto.MainnetByte, owner)
	spend, err := NewTxBuilder(owner.Spend.Private, owner.View.Private, owner.Spend.Public, owned, 1_000).
		WithVersion(TxVersionCLSAG).WithDecoys(decoys).Build(amount-10_000_000, address, address)
	if err != nil {
		t.Fatal(err)
	}
	if spend.Tx.Inputs[0].KeyImage != image {
		t.Fatal("migration key image differs from the CLSAG spend image")
	}
	if err := NewTxVerifier(utxos).VerifyTxAtHeight(&spend.Tx, 15); err == nil ||
		!strings.Contains(err.Error(), "spent") {
		t.Fatalf("verifier accepted slashed source: %v", err)
	}
	if err := utxos.ApplyBlock(&Block{Header: BlockHeader{Height: 15}, Txs: []Transaction{spend.Tx}}); err == nil {
		t.Fatal("state transition accepted slashed source")
	}
}

func TestCollateralImageRollbackAndReplay(t *testing.T) {
	_, _, _, _, _, migration, _, registry, utxos := makeSlashSettlementFixture(t, []uint64{MinStakeNAPR})
	image := migration.Lots[0].OwnerKeyImage
	extra, err := EncodeStakeCollateralMigrationExtraV2(migration)
	if err != nil {
		t.Fatal(err)
	}
	txs := []Transaction{{Version: TxVersionStake, Extra: extra}}
	reset := func(alreadySpent bool) {
		entry := registry.validators[migration.PubKey.Hex()]
		entry.StakeMigrationNonce = 0
		entry.CollateralLots[0].MigrationVersion = 0
		utxos.unmarkCollateralKeyImage(image)
		if alreadySpent {
			utxos.MarkSpent(image)
		}
	}

	reset(false)
	rollback, err := registry.ApplyBlockStakeTxs(txs, 11)
	if err != nil {
		t.Fatal(err)
	}
	rollback()
	if utxos.IsSpent(image) {
		t.Fatal("rollback kept an image inserted by the rejected block")
	}

	// A V4 deposit spent the image first; rollback must not release it.
	reset(true)
	registry.validators[migration.PubKey.Hex()].CollateralLots[0].StakeKeyImage = image
	rollback, err = registry.ApplyBlockStakeTxs(txs, 11)
	if err != nil {
		t.Fatal(err)
	}
	rollback()
	if !utxos.IsSpent(image) {
		t.Fatal("rollback released the deposit key image")
	}

	// Restart with the persistent index already holding the image.
	reset(true)
	registry.validators[migration.PubKey.Hex()].CollateralLots[0].StakeKeyImage = crypto.KeyImage{}
	if _, err := registry.ApplyBlockStakeTxs(txs, 11); err == nil {
		t.Fatal("live migration accepted a previously spent source")
	}
	if err := registry.ReplayBlockStakeTxs(txs, 11); err != nil {
		t.Fatalf("replay of committed migration: %v", err)
	}

	// The same block cannot both spend the source and migrate it.
	reset(false)
	spendInBlock := Transaction{Version: TxVersionCLSAG, Inputs: []RingInput{{KeyImage: image}}}
	if err := registry.ValidateBlockStakeTxs(append([]Transaction{spendInBlock}, txs...), 11); err == nil {
		t.Fatal("same-block spend and migration accepted")
	}
}
