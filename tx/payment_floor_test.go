// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package tx

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// The smallest amount the builders pay. A node asks SoftDustLimit more fee
// for each output below SoftDustLimit before it takes a transaction from a
// peer, and the SOQ payment builders price the fee by size alone, so they make
// no such output: a payee amount below MinPaymentValue is refused, and a
// remainder below it is left to the fee. Each case stands at the floor and one
// shor below it. The USDSOQ builders pay that further fee for their asset
// outputs and the marker instead.

// longScript is a script whose per-byte floor is above SoftDustLimit.
func longScript() []byte { return bytes.Repeat([]byte{0x51}, 200) }

// paid is what the inputs hold above the outputs: the fee the transaction pays.
func paid(inputs []types.UTXO, tr *Transaction) int64 {
	var total int64
	for _, u := range inputs {
		total += u.Value
	}
	for _, o := range tr.Outputs {
		total -= o.Value
	}
	return total
}

func TestMinPaymentValueIsTheLargerOfTheTwoFloors(t *testing.T) {
	if SoftDustLimit != 1_000_000 {
		t.Errorf("SoftDustLimit = %d, want 1000000: the node's DEFAULT_DUST_LIMIT, a hundredth of a coin", SoftDustLimit)
	}
	// The per-byte floor of a script passes the soft limit at 145 bytes:
	// 6,500 x (8 value bytes + 1 length byte + 145) = 1,001,000.
	for _, c := range []struct {
		scriptLen int
		want      int64
	}{
		{0, 1_000_000},
		{34, 1_000_000},
		{144, 1_000_000},
		{145, 1_001_000},
		{200, 1_358_500},
		{253, 1_716_000}, // the length takes 3 bytes from here
	} {
		script := bytes.Repeat([]byte{0x51}, c.scriptLen)
		got := MinPaymentValue(script)
		if got != c.want {
			t.Errorf("a script of %d bytes: MinPaymentValue = %d, want %d", c.scriptLen, got, c.want)
		}
		if got < SoftDustLimit || got < MinOutputValue(script) {
			t.Errorf("a script of %d bytes: MinPaymentValue %d is below a floor (%d, %d)", c.scriptLen, got, SoftDustLimit, MinOutputValue(script))
		}
	}
	if got := MinPaymentValue(ScriptP2WPKH(hash32(0))); got != SoftDustLimit {
		t.Errorf("an address output: MinPaymentValue = %d, want SoftDustLimit %d", got, SoftDustLimit)
	}
}

func TestBuildSendHoldsThePayeeToThePaymentFloor(t *testing.T) {
	in := []types.UTXO{realUTXO(t, 0x10, 0, 5_000_000_000)}
	payee, change := ScriptP2WPKH(hash32(0x02)), ScriptP2WPKH(hash32(0x03))
	floor := MinPaymentValue(payee)
	for _, amount := range []int64{DustThreshold, 500_000, floor - 1} {
		tr, err := BuildSendTransaction(in, payee, amount, change, types.RecommendedFeeRate)
		if !errors.Is(err, ErrBelowDust) || tr != nil {
			t.Errorf("a payee amount of %d: err = %v, transaction returned %v; want ErrBelowDust and none", amount, err, tr != nil)
		}
	}
	tr, err := BuildSendTransaction(in, payee, floor, change, types.RecommendedFeeRate)
	if err != nil {
		t.Fatalf("a payee amount at the floor, %d: %v", floor, err)
	}
	if tr.Outputs[0].Value != floor || !bytes.Equal(tr.Outputs[0].ScriptPubKey, payee) {
		t.Errorf("the payee output carries %d, want %d to the payee's script", tr.Outputs[0].Value, floor)
	}
}

func TestBuildSendFoldsARemainderBelowThePaymentFloor(t *testing.T) {
	const amount = int64(1_000_000_000)
	rate := types.RecommendedFeeRate
	payee, change := ScriptP2WPKH(hash32(0x02)), ScriptP2WPKH(hash32(0x03))
	probe, err := BuildSendTransaction([]types.UTXO{realUTXO(t, 0x10, 0, 5_000_000_000)}, payee, amount, change, rate)
	if err != nil {
		t.Fatal(err)
	}
	sizeFee := probe.EstimateFee(rate) // the two-output form
	floor := MinPaymentValue(change)

	for _, remainder := range []int64{DustThreshold, 500_000, floor - 1} {
		in := []types.UTXO{realUTXO(t, 0x10, 0, amount+sizeFee+remainder)}
		tr, err := BuildSendTransaction(in, payee, amount, change, rate)
		if err != nil {
			t.Fatalf("a remainder of %d: %v", remainder, err)
		}
		if len(tr.Outputs) != 1 || tr.Outputs[0].Value != amount {
			t.Errorf("a remainder of %d: %d outputs, want the payee's alone", remainder, len(tr.Outputs))
		}
		if got := paid(in, tr); got != sizeFee+remainder {
			t.Errorf("a remainder of %d: the fee paid is %d, want the size fee %d and the remainder", remainder, got, sizeFee)
		}
	}

	in := []types.UTXO{realUTXO(t, 0x10, 0, amount+sizeFee+floor)}
	tr, err := BuildSendTransaction(in, payee, amount, change, rate)
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Outputs) != 2 || tr.Outputs[1].Value != floor || !bytes.Equal(tr.Outputs[1].ScriptPubKey, change) {
		t.Errorf("a remainder at the floor, %d: outputs %+v, want it as the change output", floor, tr.Outputs)
	}
	if got := paid(in, tr); got != sizeFee {
		t.Errorf("a remainder at the floor: the fee paid is %d, want the size fee %d", got, sizeFee)
	}
}

// A script long enough that its per-byte floor is above SoftDustLimit is held
// to the per-byte floor, as a payee and as the change script.
func TestALongScriptIsHeldToItsPerByteFloor(t *testing.T) {
	const amount = int64(1_000_000_000)
	rate := types.RecommendedFeeRate
	long, short := longScript(), ScriptP2WPKH(hash32(0x03))
	floor := MinPaymentValue(long)
	if floor != MinOutputValue(long) || floor <= SoftDustLimit {
		t.Fatalf("the floor of a %d-byte script is %d, want its per-byte floor %d, above SoftDustLimit", len(long), floor, MinOutputValue(long))
	}

	big := []types.UTXO{realUTXO(t, 0x10, 0, 5_000_000_000)}
	for _, value := range []int64{SoftDustLimit, floor - 1} {
		if _, err := BuildSendTransaction(big, long, value, short, rate); !errors.Is(err, ErrBelowDust) {
			t.Errorf("a payee amount of %d to the long script: err = %v, want ErrBelowDust", value, err)
		}
	}
	if _, err := BuildSendTransaction(big, long, floor, short, rate); err != nil {
		t.Errorf("a payee amount at the floor of the long script, %d: %v", floor, err)
	}

	probe, err := BuildSendTransaction(big, short, amount, long, rate)
	if err != nil {
		t.Fatal(err)
	}
	sizeFee := probe.EstimateFee(rate)
	under := []types.UTXO{realUTXO(t, 0x10, 0, amount+sizeFee+floor-1)}
	tr, err := BuildSendTransaction(under, short, amount, long, rate)
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Outputs) != 1 || paid(under, tr) != sizeFee+floor-1 {
		t.Errorf("a remainder one shor under the floor of the long change script: %d outputs and a fee of %d, want 1 and %d", len(tr.Outputs), paid(under, tr), sizeFee+floor-1)
	}
	at := []types.UTXO{realUTXO(t, 0x10, 0, amount+sizeFee+floor)}
	tr, err = BuildSendTransaction(at, short, amount, long, rate)
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Outputs) != 2 || tr.Outputs[1].Value != floor {
		t.Errorf("a remainder at the floor of the long change script: outputs %+v, want the change of %d", tr.Outputs, floor)
	}
}

// The fee limits are checked on the fee by size, before the remainder is
// known, so a remainder left to the fee takes the fee paid above MaxFeeShors
// by less than the floor of the change script, and a size fee one shor above
// the limit is refused whatever the remainder.
func TestTheFeeLimitIsCheckedBeforeARemainderIsFolded(t *testing.T) {
	const amount = int64(1_000_000_000)
	rate := types.RecommendedFeeRate
	payee, change := ScriptP2WPKH(hash32(0x02)), ScriptP2WPKH(hash32(0x03))
	remainder := MinPaymentValue(change) - 1
	old := MaxFeeShors
	defer func() { MaxFeeShors = old }()

	probe, err := BuildSendTransaction([]types.UTXO{realUTXO(t, 0x10, 0, 5_000_000_000)}, payee, amount, change, rate)
	if err != nil {
		t.Fatal(err)
	}
	sizeFee := probe.EstimateFee(rate)
	in := []types.UTXO{realUTXO(t, 0x10, 0, amount+sizeFee+remainder)}

	MaxFeeShors = sizeFee
	tr, err := BuildSendTransaction(in, payee, amount, change, rate)
	if err != nil {
		t.Fatalf("a size fee at MaxFeeShors with a remainder of %d: %v", remainder, err)
	}
	if got := paid(in, tr); len(tr.Outputs) != 1 || got != MaxFeeShors+remainder {
		t.Errorf("a size fee at MaxFeeShors: %d outputs and a fee of %d, want 1 and MaxFeeShors + %d", len(tr.Outputs), got, remainder)
	}
	MaxFeeShors = sizeFee - 1
	if tr, err := BuildSendTransaction(in, payee, amount, change, rate); !errors.Is(err, ErrFeeTooHigh) || tr != nil {
		t.Errorf("a size fee one shor above MaxFeeShors: err = %v, want ErrFeeTooHigh", err)
	}
	MaxFeeShors = old

	// The same order in a batch.
	outputs := batchOutputs(4, amount)
	batchProbe, err := BuildBatchTransaction([]types.UTXO{realUTXO(t, 0x10, 0, 10_000_000_000)}, outputs, change, rate)
	if err != nil {
		t.Fatal(err)
	}
	batchFee := batchProbe.EstimateFee(rate)
	batchIn := []types.UTXO{realUTXO(t, 0x10, 0, 4*amount+batchFee+remainder)}
	MaxFeeShors = batchFee
	tr, err = BuildBatchTransaction(batchIn, outputs, change, rate)
	if err != nil {
		t.Fatalf("a batch with a size fee at MaxFeeShors and a remainder of %d: %v", remainder, err)
	}
	if got := paid(batchIn, tr); len(tr.Outputs) != 4 || got != MaxFeeShors+remainder {
		t.Errorf("a batch with a size fee at MaxFeeShors: %d outputs and a fee of %d, want 4 and MaxFeeShors + %d", len(tr.Outputs), got, remainder)
	}
	MaxFeeShors = batchFee - 1
	if tr, err := BuildBatchTransaction(batchIn, outputs, change, rate); !errors.Is(err, ErrFeeTooHigh) || tr != nil {
		t.Errorf("a batch with a size fee one shor above MaxFeeShors: err = %v, want ErrFeeTooHigh", err)
	}
}

func TestSweepHoldsItsOutputToThePaymentFloor(t *testing.T) {
	const rate = int64(1000)
	dest := ScriptP2WPKH(hash32(0x02))
	probe, err := BuildSweepTransaction([]types.UTXO{realUTXO(t, 0x10, 0, 5_000_000_000)}, dest, rate)
	if err != nil {
		t.Fatal(err)
	}
	fee := int64(5_000_000_000) - probe.Outputs[0].Value
	floor := MinPaymentValue(dest)

	for _, left := range []int64{DustThreshold, 500_000, floor - 1} {
		tr, err := BuildSweepTransaction([]types.UTXO{realUTXO(t, 0x10, 0, fee+left)}, dest, rate)
		if !errors.Is(err, ErrBelowDust) || tr != nil {
			t.Errorf("inputs worth the fee and %d: err = %v, transaction returned %v; want ErrBelowDust and none", left, err, tr != nil)
		}
	}
	tr, err := BuildSweepTransaction([]types.UTXO{realUTXO(t, 0x10, 0, fee+floor)}, dest, rate)
	if err != nil {
		t.Fatalf("inputs worth the fee and the floor, %d: %v", floor, err)
	}
	if len(tr.Outputs) != 1 || tr.Outputs[0].Value != floor {
		t.Errorf("the sweep's output carries %d, want %d", tr.Outputs[0].Value, floor)
	}
}

func TestBatchHoldsEveryPayeeToThePaymentFloor(t *testing.T) {
	change := ScriptP2WPKH(hash32(0x03))
	in := []types.UTXO{realUTXO(t, 0x10, 0, 50_000_000_000)}
	floor := MinPaymentValue(ScriptP2WPKH(hash32(0x40)))

	for _, value := range []int64{DustThreshold, 500_000, floor - 1} {
		outputs := batchOutputs(3, 1_000_000_000)
		outputs[1].Value = value
		tr, err := BuildBatchTransaction(in, outputs, change, 1000)
		if !errors.Is(err, ErrBelowDust) || tr != nil {
			t.Errorf("one payee amount of %d: err = %v, transaction returned %v; want ErrBelowDust and none", value, err, tr != nil)
			continue
		}
		if !strings.Contains(err.Error(), "output 1") {
			t.Errorf("one payee amount of %d: the refusal %q does not name output 1", value, err)
		}
	}
	outputs := batchOutputs(3, 1_000_000_000)
	outputs[1].Value = floor
	tr, err := BuildBatchTransaction(in, outputs, change, 1000)
	if err != nil {
		t.Fatalf("one payee amount at the floor, %d: %v", floor, err)
	}
	if tr.Outputs[1].Value != floor {
		t.Errorf("output 1 carries %d, want %d", tr.Outputs[1].Value, floor)
	}
}

func TestBatchFoldsARemainderBelowThePaymentFloor(t *testing.T) {
	const rate = int64(1000)
	change := ScriptP2WPKH(hash32(0x03))
	outputs := batchOutputs(4, 1_000_000_000)
	probe, err := BuildBatchTransaction([]types.UTXO{realUTXO(t, 0x10, 0, 10_000_000_000)}, outputs, change, rate)
	if err != nil {
		t.Fatal(err)
	}
	sizeFee := probe.EstimateFee(rate)
	floor := MinPaymentValue(change)

	for _, remainder := range []int64{DustThreshold, 500_000, floor - 1} {
		in := []types.UTXO{realUTXO(t, 0x10, 0, 4_000_000_000+sizeFee+remainder)}
		tr, err := BuildBatchTransaction(in, outputs, change, rate)
		if err != nil {
			t.Fatalf("a remainder of %d: %v", remainder, err)
		}
		if len(tr.Outputs) != 4 || paid(in, tr) != sizeFee+remainder {
			t.Errorf("a remainder of %d: %d outputs and a fee of %d, want the 4 payees and %d", remainder, len(tr.Outputs), paid(in, tr), sizeFee+remainder)
		}
	}
	in := []types.UTXO{realUTXO(t, 0x10, 0, 4_000_000_000+sizeFee+floor)}
	tr, err := BuildBatchTransaction(in, outputs, change, rate)
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Outputs) != 5 || tr.Outputs[4].Value != floor || !bytes.Equal(tr.Outputs[4].ScriptPubKey, change) {
		t.Errorf("a remainder at the floor, %d: %d outputs, want 5 with the change last", floor, len(tr.Outputs))
	}
}

// The SOQ change of the two USDSOQ builders is held to the payment floor as
// the change of a payment is.
func TestUSDSOQBuildersFoldSOQChangeBelowThePaymentFloor(t *testing.T) {
	recipient := ScriptV7USDSOQHolding(hash32(0x07))
	assetChange := ScriptV7USDSOQHolding(hash32(0x08))
	native := ScriptP2WPKH(hash32(0x02))
	authority := hash32(0x05)
	rate := types.RecommendedFeeRate
	floor := MinPaymentValue(native)
	const funds = 100 * types.ShorsPerSOQ

	t.Run("mint", func(t *testing.T) {
		probe, err := BuildMintUSDSOQTransaction([]types.UTXO{realUTXO(t, 0x10, 0, funds)}, recipient, 5_000_000_000, native, authority, rate)
		if err != nil {
			t.Fatal(err)
		}
		fee := funds - soqValueOf(probe, native)
		for _, left := range []int64{DustThreshold, 500_000, floor - 1} {
			tr, err := BuildMintUSDSOQTransaction([]types.UTXO{realUTXO(t, 0x10, 0, fee+left)}, recipient, 5_000_000_000, native, authority, rate)
			if err != nil {
				t.Fatalf("SOQ left over of %d: %v", left, err)
			}
			if len(tr.Outputs) != 2 || soqValueOf(tr, native) != 0 {
				t.Errorf("SOQ left over of %d: %d outputs and %d shors of change, want the asset output and the marker alone", left, len(tr.Outputs), soqValueOf(tr, native))
			}
		}
		tr, err := BuildMintUSDSOQTransaction([]types.UTXO{realUTXO(t, 0x10, 0, fee+floor)}, recipient, 5_000_000_000, native, authority, rate)
		if err != nil {
			t.Fatal(err)
		}
		if len(tr.Outputs) != 3 || soqValueOf(tr, native) != floor {
			t.Errorf("SOQ left over at the floor: %d outputs and %d shors of change, want 3 and %d", len(tr.Outputs), soqValueOf(tr, native), floor)
		}
	})

	t.Run("send", func(t *testing.T) {
		asset := []types.UTXO{realUTXO(t, 0x20, 0, 9_000_000_000)}
		probe, err := BuildSendUSDSOQTransaction(asset, []types.UTXO{realUTXO(t, 0x21, 0, funds)}, recipient, 5_000_000_000, assetChange, native, rate)
		if err != nil {
			t.Fatal(err)
		}
		fee := funds - soqValueOf(probe, native)
		for _, left := range []int64{DustThreshold, 500_000, floor - 1} {
			tr, err := BuildSendUSDSOQTransaction(asset, []types.UTXO{realUTXO(t, 0x21, 0, fee+left)}, recipient, 5_000_000_000, assetChange, native, rate)
			if err != nil {
				t.Fatalf("SOQ left over of %d: %v", left, err)
			}
			if len(tr.Outputs) != 2 || soqValueOf(tr, native) != 0 {
				t.Errorf("SOQ left over of %d: %d outputs and %d shors of change, want the two asset outputs alone", left, len(tr.Outputs), soqValueOf(tr, native))
			}
		}
		tr, err := BuildSendUSDSOQTransaction(asset, []types.UTXO{realUTXO(t, 0x21, 0, fee+floor)}, recipient, 5_000_000_000, assetChange, native, rate)
		if err != nil {
			t.Fatal(err)
		}
		if len(tr.Outputs) != 3 || soqValueOf(tr, native) != floor {
			t.Errorf("SOQ left over at the floor: %d outputs and %d shors of change, want 3 and %d", len(tr.Outputs), soqValueOf(tr, native), floor)
		}
	})
}

// nodeRelayMinimum is the fee a node asks of a transaction that arrives from
// a peer, counted from the outputs apart from the builder: the relay rate for
// the virtual size, and 1,000,000 shors (the default soft dust limit) for each
// output below 1,000,000 whose script is spendable, whatever its asset
// (src/soqucoin-fees.cpp, GetSoqucoinMinRelayFee and GetSoqucoinDustFee;
// src/primitives/transaction.h, CTxOut::IsDust). It returns the fee and the
// number of outputs counted.
func nodeRelayMinimum(tr *Transaction) (int64, int) {
	counted := 0
	for _, o := range tr.Outputs {
		unspendable := len(o.ScriptPubKey) > 0 && o.ScriptPubKey[0] == 0x6a // OP_RETURN
		if o.Value < 1_000_000 && !unspendable {
			counted++
		}
	}
	return types.MinRelayFeeRate*tr.VSize() + int64(counted)*1_000_000, counted
}

// The USDSOQ builders pay the node's soft dust fee for every output a peer
// counts: the mint's authority marker (value 0) always, and an asset amount or
// asset change below 1,000,000 units. The fee is the fee by size and
// SoftDustLimit for each such output, so a peer takes the transaction.
func TestUSDSOQBuildersPayTheSoftDustFeeForEveryOutputAPeerCounts(t *testing.T) {
	recipient := ScriptV7USDSOQHolding(hash32(0x07))
	assetChange := ScriptV7USDSOQHolding(hash32(0x08))
	native := ScriptP2WPKH(hash32(0x02))
	authority := hash32(0x05)
	const funds = 100 * types.ShorsPerSOQ
	soq := []types.UTXO{realUTXO(t, 0x21, 0, funds)}

	check := func(t *testing.T, tr *Transaction, err error, rate int64, wantCounted int) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if len(tr.Outputs) != 3 {
			t.Fatalf("%d outputs, want 3", len(tr.Outputs))
		}
		minimum, counted := nodeRelayMinimum(tr)
		if counted != wantCounted {
			t.Fatalf("%d outputs below 1,000,000, want %d", counted, wantCounted)
		}
		fee := funds - soqValueOf(tr, native)
		if fee < minimum {
			t.Errorf("at %d shors/vB the fee is %d, a peer asks %d", rate, fee, minimum)
		}
		if want := tr.EstimateFee(rate) + int64(counted)*1_000_000; fee != want {
			t.Errorf("at %d shors/vB the fee is %d, want the fee by size and 1,000,000 for each of %d outputs, %d", rate, fee, counted, want)
		}
	}

	for _, rate := range []int64{types.MinRelayFeeRate, types.RecommendedFeeRate} {
		t.Run(fmt.Sprintf("mint, marker alone, %d", rate), func(t *testing.T) {
			tr, err := BuildMintUSDSOQTransaction(soq, recipient, 5_000_000_000, native, authority, rate)
			check(t, tr, err, rate, 1)
		})
		t.Run(fmt.Sprintf("mint of 500,000 units, %d", rate), func(t *testing.T) {
			tr, err := BuildMintUSDSOQTransaction(soq, recipient, 500_000, native, authority, rate)
			check(t, tr, err, rate, 2)
		})
		t.Run(fmt.Sprintf("mint of 999,999 units, %d", rate), func(t *testing.T) {
			tr, err := BuildMintUSDSOQTransaction(soq, recipient, 999_999, native, authority, rate)
			check(t, tr, err, rate, 2)
		})
		t.Run(fmt.Sprintf("mint of 1,000,000 units, %d", rate), func(t *testing.T) {
			tr, err := BuildMintUSDSOQTransaction(soq, recipient, 1_000_000, native, authority, rate)
			check(t, tr, err, rate, 1)
		})
		t.Run(fmt.Sprintf("send of 500,000 units, %d", rate), func(t *testing.T) {
			asset := []types.UTXO{realUTXO(t, 0x20, 0, 5_000_500_000)}
			tr, err := BuildSendUSDSOQTransaction(asset, soq, recipient, 500_000, assetChange, native, rate)
			check(t, tr, err, rate, 1)
		})
		t.Run(fmt.Sprintf("send with 500,000 units of change, %d", rate), func(t *testing.T) {
			asset := []types.UTXO{realUTXO(t, 0x20, 0, 5_000_500_000)}
			tr, err := BuildSendUSDSOQTransaction(asset, soq, recipient, 5_000_000_000, assetChange, native, rate)
			check(t, tr, err, rate, 1)
		})
		t.Run(fmt.Sprintf("send of 500,000 units with 500,000 of change, %d", rate), func(t *testing.T) {
			asset := []types.UTXO{realUTXO(t, 0x20, 0, 1_000_000)}
			tr, err := BuildSendUSDSOQTransaction(asset, soq, recipient, 500_000, assetChange, native, rate)
			check(t, tr, err, rate, 2)
		})
	}
}

// The asset amount and the asset change of the USDSOQ builders are counted in
// the asset's units and are not refused below the payment floor: a peer's soft
// dust fee for each is paid in SOQ instead. Asset change below the per-byte
// floor is left out of the transaction, which the node refuses as not
// conserving the asset.
func TestUSDSOQAssetOutputsAreNotHeldToThePaymentFloor(t *testing.T) {
	recipient := ScriptV7USDSOQHolding(hash32(0x07))
	assetChange := ScriptV7USDSOQHolding(hash32(0x08))
	native := ScriptP2WPKH(hash32(0x02))
	authority := hash32(0x05)
	rate := types.RecommendedFeeRate
	soq := []types.UTXO{realUTXO(t, 0x21, 0, 100*types.ShorsPerSOQ)}
	const units = int64(500_000) // between the per-byte floor and the payment floor
	accepted := func(name string, tr *Transaction) {
		t.Helper()
		minimum, _ := nodeRelayMinimum(tr)
		if fee := 100*types.ShorsPerSOQ - soqValueOf(tr, native); fee < minimum {
			t.Errorf("%s: the fee is %d, a peer asks %d", name, fee, minimum)
		}
	}

	mint, err := BuildMintUSDSOQTransaction(soq, recipient, units, native, authority, rate)
	if err != nil {
		t.Fatalf("a mint of %d units: %v", units, err)
	}
	accepted("a mint of 500,000 units", mint)
	asset := []types.UTXO{realUTXO(t, 0x20, 0, 5_000_000_000+units)}
	tr, err := BuildSendUSDSOQTransaction(asset, soq, recipient, 5_000_000_000, assetChange, native, rate)
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Outputs) != 3 || tr.Outputs[1].Value != units || !bytes.Equal(tr.Outputs[1].ScriptPubKey, assetChange) {
		t.Errorf("asset change of %d units: outputs %+v, want it as the second output", units, tr.Outputs)
	}
	accepted("asset change of 500,000 units", tr)
	send, err := BuildSendUSDSOQTransaction(asset, soq, recipient, units, assetChange, native, rate)
	if err != nil {
		t.Fatalf("a send of %d units: %v", units, err)
	}
	accepted("a send of 500,000 units", send)
}
