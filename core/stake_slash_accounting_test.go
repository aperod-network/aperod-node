package core

import (
	"bytes"
	"encoding/binary"
	"math"
	"math/big"
	"math/rand/v2"
	"reflect"
	"sort"
	"testing"

	"github.com/aperod/aperod/crypto"
)

// Independent reference: arbitrary-precision percentage multiplication and a
// stable sort, unlike production preview's quotient/remainder-class passes.
func referenceStakeSlash(stake uint64, queue []UnbondingEntry) (uint64, []uint64, bool) {
	total := new(big.Int).SetUint64(stake)
	amounts := append([]uint64{stake}, make([]uint64, len(queue))...)
	for i, entry := range queue {
		amounts[i+1] = entry.Amount
		total.Add(total, new(big.Int).SetUint64(entry.Amount))
	}
	if !total.IsUint64() {
		return 0, nil, false
	}
	target := new(big.Int).Mul(total, big.NewInt(10))
	target.Div(target, big.NewInt(100))
	cuts := make([]uint64, len(amounts))
	remainders := make([]uint64, len(amounts))
	order := make([]int, len(amounts))
	var base uint64
	for i, amount := range amounts {
		n := new(big.Int).Mul(new(big.Int).SetUint64(amount), big.NewInt(10))
		q, r := new(big.Int), new(big.Int)
		q.QuoRem(n, big.NewInt(100), r)
		cuts[i], remainders[i], order[i] = q.Uint64(), r.Uint64(), i
		base += cuts[i]
	}
	sort.SliceStable(order, func(i, j int) bool {
		return remainders[order[i]] > remainders[order[j]]
	})
	extra := target.Uint64() - base
	for _, i := range order {
		if extra == 0 {
			break
		}
		cuts[i]++
		extra--
	}
	return target.Uint64(), cuts, true
}

func checkStakeSlash(t testing.TB, stake uint64, queue []UnbondingEntry) {
	t.Helper()
	var original []UnbondingEntry
	if queue != nil {
		original = make([]UnbondingEntry, len(queue))
		copy(original, queue)
	}
	want, cuts, valid := referenceStakeSlash(stake, queue)
	p, err := planStakeSlash(stake, queue)
	if !reflect.DeepEqual(queue, original) {
		t.Fatal("preview mutated caller's collateral")
	}
	if !valid {
		if err == nil || !reflect.DeepEqual(p, stakeSlashPlan{}) {
			t.Fatal("overflow must return an error and an empty plan")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if p.penalty != want || p.stakeRemaining != stake-cuts[0] ||
		p.remaining != p.exposure-p.penalty || len(p.queueRemaining) != len(queue) {
		t.Fatalf("plan differs from arbitrary-precision reference: %+v", p)
	}
	total := new(big.Int).SetUint64(p.stakeRemaining)
	for i, entry := range queue {
		actual := p.queueRemaining[i]
		if actual.Amount != entry.Amount-cuts[i+1] || actual.EndBlock != entry.EndBlock {
			t.Fatalf("queue[%d] differs from reference or release height changed", i)
		}
		total.Add(total, new(big.Int).SetUint64(actual.Amount))
		cut := cuts[i+1]
		if cut < entry.Amount/10 || cut > entry.Amount/10+1 || cut > entry.Amount {
			t.Fatal("bucket penalty exceeds its rounded ten-percent share")
		}
	}
	if total.Cmp(new(big.Int).SetUint64(p.remaining)) != 0 {
		t.Fatal("remaining collateral does not conserve value")
	}
	if stake-cuts[0] > stake || cuts[0] < stake/10 || cuts[0] > stake/10+1 {
		t.Fatal("active collateral penalty exceeds its rounded ten-percent share")
	}
	if (queue == nil) != (p.queueRemaining == nil) {
		t.Fatal("nil/empty queue representation changed")
	}
	if len(p.queueRemaining) != 0 {
		p.queueRemaining[0].Amount = 0
		if !reflect.DeepEqual(queue, original) {
			t.Fatal("plan aliases caller's collateral")
		}
	}
}

func TestStakeSlashAccountingBoundaries(t *testing.T) {
	for _, n := range []uint64{
		0, 1, 9, 10, 11, 19, 20, 99, 100, 101,
		MinStakeNAPR - 1, MinStakeNAPR, MinStakeNAPR + 1,
		MaxStakeNAPR, math.MaxUint64 / 10, math.MaxUint64 - 1, math.MaxUint64,
	} {
		checkStakeSlash(t, n, nil)
		checkStakeSlash(t, n, []UnbondingEntry{})
		checkStakeSlash(t, 0, []UnbondingEntry{{Amount: n, EndBlock: math.MaxUint64}})
	}
	checkStakeSlash(t, math.MaxUint64-11, []UnbondingEntry{{Amount: 11, EndBlock: 100}})
	checkStakeSlash(t, math.MaxUint64, []UnbondingEntry{{Amount: 1}})
	checkStakeSlash(t, 0, []UnbondingEntry{{Amount: math.MaxUint64}, {Amount: 1}})
}

func TestStakeSlashAccountingCannotEvadeThroughQueueSplitting(t *testing.T) {
	queue := make([]UnbondingEntry, 100)
	for i := range queue {
		queue[i] = UnbondingEntry{Amount: 1, EndBlock: 1000}
	}
	p, err := planStakeSlash(0, queue)
	if err != nil || p.penalty != 10 {
		t.Fatalf("splitting into one-nAPRO entries changed penalty: %+v, %v", p, err)
	}
	checkStakeSlash(t, 0, queue)
	unsplit, err := planStakeSlash(0, []UnbondingEntry{{Amount: 100, EndBlock: 1000}})
	if err != nil || unsplit.penalty != p.penalty || unsplit.remaining != p.remaining {
		t.Fatal("queue partition changed aggregate penalty")
	}
}

func TestStakeSlashAccountingRemaindersUseStableLargestShares(t *testing.T) {
	p, err := planStakeSlash(19, []UnbondingEntry{{Amount: 9, EndBlock: 4}, {Amount: 8, EndBlock: 2}})
	if err != nil {
		t.Fatal(err)
	}
	// floor(36 / 10) = 3: initial cuts [1,0,0], then the two
	// remainder-9 buckets receive the two remaining indivisible units.
	if p.penalty != 3 || p.stakeRemaining != 17 ||
		p.queueRemaining[0].Amount != 8 || p.queueRemaining[1].Amount != 8 {
		t.Fatalf("unexpected largest-remainder allocation: %+v", p)
	}
	checkStakeSlash(t, 19, []UnbondingEntry{{Amount: 9, EndBlock: 4}, {Amount: 8, EndBlock: 2}})
}

func TestStakeSlashAccountingRetainsBelowMinimumRemainder(t *testing.T) {
	p, err := planStakeSlash(MinStakeNAPR, nil)
	if err != nil || p.penalty != MinStakeNAPR/10 ||
		p.stakeRemaining != MinStakeNAPR-MinStakeNAPR/10 || p.stakeRemaining >= MinStakeNAPR {
		t.Fatal("minimum collateral must not suppress the penalty or destroy its remainder")
	}
}

func TestStakeSlashAccountingDeterministicReference(t *testing.T) {
	random := rand.New(rand.NewPCG(0x534c415348, 0x4143434f554e54))
	for range 10000 {
		count := random.IntN(32)
		divisor := uint64(count + 1)
		stake := random.Uint64() / divisor
		queue := make([]UnbondingEntry, count)
		for i := range queue {
			queue[i] = UnbondingEntry{Amount: random.Uint64() / divisor, EndBlock: random.Uint64()}
		}
		checkStakeSlash(t, stake, queue)
	}
}

func TestStakeSlashAccountingEveryRemainderCombination(t *testing.T) {
	for stake := uint64(0); stake < 20; stake++ {
		for a := uint64(0); a < 20; a++ {
			for b := uint64(0); b < 20; b++ {
				checkStakeSlash(t, stake, []UnbondingEntry{
					{Amount: a, EndBlock: 17},
					{Amount: b, EndBlock: math.MaxUint64},
				})
			}
		}
	}
}

func TestStakeSlashAccountingConcurrentPreviews(t *testing.T) {
	queue := []UnbondingEntry{
		{Amount: MaxStakeNAPR + 9, EndBlock: 10000},
		{Amount: 19, EndBlock: 12345},
	}
	for range 16 {
		t.Run("shared-immutable-collateral", func(t *testing.T) {
			t.Parallel()
			checkStakeSlash(t, MinStakeNAPR+1, queue)
		})
	}
}

func FuzzStakeSlashAccounting(f *testing.F) {
	f.Add(make([]byte, 8))
	f.Add(make([]byte, 24))
	overflow := make([]byte, 24)
	binary.LittleEndian.PutUint64(overflow[:8], math.MaxUint64)
	binary.LittleEndian.PutUint64(overflow[8:16], 1)
	f.Add(overflow)
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) < 8 || len(data) > 8+16*32 || (len(data)-8)%16 != 0 {
			return
		}
		stake := binary.LittleEndian.Uint64(data[:8])
		queue := make([]UnbondingEntry, (len(data)-8)/16)
		for i := range queue {
			offset := 8 + 16*i
			queue[i] = UnbondingEntry{
				Amount:   binary.LittleEndian.Uint64(data[offset : offset+8]),
				EndBlock: binary.LittleEndian.Uint64(data[offset+8 : offset+16]),
			}
		}
		checkStakeSlash(t, stake, queue)
	})
}

func TestStakeCollateralSlashLotAllocationIsAggregateAndCanonical(t *testing.T) {
	first := StakeCollateralLot{TxHash: crypto.HashStr("lot-a"), Amount: 9, DepositHeight: 2}
	second := StakeCollateralLot{TxHash: crypto.HashStr("lot-b"), Amount: 9, DepositHeight: 3}
	third := StakeCollateralLot{TxHash: crypto.HashStr("lot-c"), Amount: 2, DepositHeight: 4}
	original := []StakeCollateralLot{first, second, third}
	exposure, burn, cuts, err := planStakeCollateralSlashLots(original)
	if err != nil {
		t.Fatal(err)
	}
	if exposure != 20 || burn != 2 || len(cuts) != 3 {
		t.Fatalf("wrong exposure or aggregate burn: exposure=%d burn=%d cuts=%+v", exposure, burn, cuts)
	}
	for _, cut := range cuts {
		if cut.lot.Amount == 9 && (cut.burn != 1 || cut.remaining != 8) {
			t.Fatalf("wrong largest-remainder allocation for 9-unit lot: %+v", cut)
		}
		if cut.lot.Amount == 2 && (cut.burn != 0 || cut.remaining != 2) {
			t.Fatalf("wrong largest-remainder allocation for 2-unit lot: %+v", cut)
		}
	}
	_, tieBurn, tieCuts, err := planStakeCollateralSlashLots([]StakeCollateralLot{first, second})
	if err != nil || tieBurn != 1 {
		t.Fatalf("wrong equal-remainder penalty: burn=%d err=%v", tieBurn, err)
	}
	expectedTiedOutpoint := first.TxHash
	if bytes.Compare(second.TxHash[:], first.TxHash[:]) < 0 {
		expectedTiedOutpoint = second.TxHash
	}
	if len(tieCuts) != 2 || tieCuts[0].lot.TxHash != expectedTiedOutpoint ||
		tieCuts[0].burn != 1 || tieCuts[1].burn != 0 {
		t.Fatalf("equal remainders did not use canonical outpoint order: %+v", tieCuts)
	}
	reversed := []StakeCollateralLot{third, second, first}
	_, reversedBurn, reversedCuts, err := planStakeCollateralSlashLots(reversed)
	if err != nil {
		t.Fatal(err)
	}
	if reversedBurn != burn || !reflect.DeepEqual(reversedCuts, cuts) {
		t.Fatal("input order changed canonical lot allocation")
	}
	if !reflect.DeepEqual(original, []StakeCollateralLot{first, second, third}) {
		t.Fatal("planner mutated caller-owned lots")
	}
	var returned uint64
	for _, cut := range cuts {
		returned += cut.remaining
		if cut.burn+cut.remaining != cut.lot.Amount {
			t.Fatalf("lot accounting does not conserve its source value: %+v", cut)
		}
	}
	if returned+burn != exposure {
		t.Fatalf("aggregate conservation failed: exposure=%d returned=%d burn=%d", exposure, returned, burn)
	}
}

func TestStakeCollateralSlashLotAllocationRejectsMalformedAndOverflow(t *testing.T) {
	valid := StakeCollateralLot{TxHash: crypto.HashStr("valid-slash-lot"), Amount: 10}
	duplicate := valid
	overflow := []StakeCollateralLot{
		{TxHash: crypto.HashStr("overflow-a"), Amount: math.MaxUint64},
		{TxHash: crypto.HashStr("overflow-b"), Amount: 1},
	}
	for name, lots := range map[string][]StakeCollateralLot{
		"empty":              nil,
		"zero hash":          {{Amount: 1}},
		"zero amount":        {{TxHash: crypto.HashStr("zero-amount")}},
		"duplicate outpoint": {valid, duplicate},
		"overflow":           overflow,
	} {
		t.Run(name, func(t *testing.T) {
			exposure, burn, cuts, err := planStakeCollateralSlashLots(lots)
			if err == nil || exposure != 0 || burn != 0 || cuts != nil {
				t.Fatalf("invalid lots returned exposure=%d burn=%d cuts=%+v err=%v", exposure, burn, cuts, err)
			}
		})
	}
}
