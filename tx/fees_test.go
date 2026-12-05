package tx

import (
	"errors"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/address"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
	"github.com/soqucoin-labs/soqucoin-sdk/utxo"
)

// realAddr returns a decodable stagenet v1 address for a distinct program, so
// the builders (which derive scriptCode from the address) can be driven.
func realAddr(t *testing.T, fill byte) string {
	t.Helper()
	a, err := address.Encode(types.Stagenet.HRP, 1, hash32(fill))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func realUTXO(t *testing.T, fill byte, vout uint32, value int64) types.UTXO {
	t.Helper()
	return types.UTXO{TxID: displayTxID, Vout: vout, Value: value, Address: realAddr(t, fill)}
}

// The weight the builder charges for MUST be the weight of the bytes it
// broadcasts. The miner's default floor compares fee against the node's
// vsize, so an estimate 2.25 vB per input short (the previous constants) puts
// every multi-input transaction below the floor at the documented rate.
func TestEstimateWeightEqualsSerializedWeightOnceSigned(t *testing.T) {
	for _, n := range []int{1, 2, 10, 25, 80, 253} {
		tr := NewTransaction()
		for i := 0; i < n; i++ {
			if err := tr.AddInput(realUTXO(t, 0x10, uint32(i), 1_000_000_000), ScriptP2WPKH(hash32(0x01))); err != nil {
				t.Fatal(err)
			}
		}
		tr.AddOutput(500_000_000, ScriptP2WPKH(hash32(0x02)))
		tr.AddOutput(400_000_000, ScriptP2WPKH(hash32(0x03)))
		before := tr.EstimateWeight()

		if err := tr.SignAll(fakeSigner{sigLen: DilithiumSigSize, pubLen: DilithiumPubKeySize}); err != nil {
			t.Fatal(err)
		}
		measured := 3*len(tr.serializeNoWitness()) + len(tr.Serialize())
		if before != measured || tr.EstimateWeight() != measured {
			t.Errorf("%d inputs: estimate before signing %d, after %d, serialized %d WU",
				n, before, tr.EstimateWeight(), measured)
		}
		// The 25-input row of Transaction Size in docs/EXCHANGE_INTEGRATION.md.
		if n == 25 && (len(tr.Serialize()) != 94_648 || measured != 98_011 || tr.VSize() != 24_503) {
			t.Errorf("25 inputs: %d bytes, %d WU, %d vB; the guide says 94,648, 98,011 and 24,503",
				len(tr.Serialize()), measured, tr.VSize())
		}
	}
}

// The node reported vsize 1073 for the real one-input two-output stagenet
// transaction recorded in docs/VERIFICATION.md; the SDK used to say 1072.
func TestSingleInputTwoOutputVSizeMatchesNode(t *testing.T) {
	tr := NewTransaction()
	if err := tr.AddInput(realUTXO(t, 0x10, 0, 5_000_000_000), ScriptP2WPKH(hash32(0x01))); err != nil {
		t.Fatal(err)
	}
	tr.AddOutput(4_000_000_000, ScriptP2WPKH(hash32(0x02)))
	tr.AddOutput(999_000_000, ScriptP2WPKH(hash32(0x03)))
	if got := tr.VSize(); got != 1073 {
		t.Fatalf("vsize = %d, node says 1073", got)
	}
	// At the recommended rate the fee clears the miner floor with the margin.
	if fee := tr.EstimateFee(types.RecommendedFeeRate); fee < 1073*types.RecommendedFeeRate {
		t.Errorf("fee %d is below the floor for 1073 vB", fee)
	}
}

func TestMinOutputValueFollowsScriptSize(t *testing.T) {
	if got := MinOutputValue(ScriptP2WPKH(hash32(0))); got != 279_500 {
		t.Errorf("34-byte script floor = %d, want 279500 (6500 x 43)", got)
	}
	if DustThreshold != 279_500 {
		t.Errorf("DustThreshold = %d, want 279500", DustThreshold)
	}
	if got := MinOutputValue(make([]byte, 22)); got != 6500*31 {
		t.Errorf("22-byte script floor = %d, want %d", got, 6500*31)
	}
}

func TestBuildSendRefusesRecipientBelowRelayFloor(t *testing.T) {
	in := []types.UTXO{realUTXO(t, 0x10, 0, 5_000_000_000)}
	spk := ScriptP2WPKH(hash32(0x02))
	for _, amt := range []int64{1, 100_000, 279_499, 279_500, 999_999} {
		_, err := BuildSendTransaction(in, spk, amt, spk, types.RecommendedFeeRate)
		if !errors.Is(err, ErrBelowDust) {
			t.Errorf("amount %d accepted: %v (below MinPaymentValue)", amt, err)
		}
	}
	if _, err := BuildSendTransaction(in, spk, 1_000_000, spk, types.RecommendedFeeRate); err != nil {
		t.Errorf("amount at the floor refused: %v", err)
	}
}

func TestBuildSendFoldsSubFloorChangeIntoFee(t *testing.T) {
	spk := ScriptP2WPKH(hash32(0x02))
	// Fee for 1 input, 2 outputs at 1000 shors/vB is (1073+1)*1000.
	fee := int64(1074) * types.RecommendedFeeRate
	amount := int64(1_000_000_000)
	for _, change := range []int64{0, 100_000, 279_499, 279_500, 999_999} {
		in := []types.UTXO{realUTXO(t, 0x10, 0, amount+fee+change)}
		tr, err := BuildSendTransaction(in, spk, amount, ScriptP2WPKH(hash32(0x03)), types.RecommendedFeeRate)
		if err != nil {
			t.Fatalf("change %d: %v", change, err)
		}
		if len(tr.Outputs) != 1 {
			t.Errorf("change %d: %d outputs, want the sub-floor change folded into fee", change, len(tr.Outputs))
		}
	}
	in := []types.UTXO{realUTXO(t, 0x10, 0, amount+fee+1_000_000)}
	tr, err := BuildSendTransaction(in, spk, amount, ScriptP2WPKH(hash32(0x03)), types.RecommendedFeeRate)
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Outputs) != 2 || tr.Outputs[1].Value != 1_000_000 {
		t.Errorf("change at the floor should be emitted: %+v", tr.Outputs)
	}
}

func TestBuildSendRefusesBadAmounts(t *testing.T) {
	in := []types.UTXO{realUTXO(t, 0x10, 0, 5_000_000_000)}
	spk := ScriptP2WPKH(hash32(0x02))
	for _, amt := range []int64{0, -1, -5_000_000_000, MaxMoney + 1} {
		if _, err := BuildSendTransaction(in, spk, amt, spk, types.RecommendedFeeRate); !errors.Is(err, ErrInvalidAmount) {
			t.Errorf("amount %d accepted: %v", amt, err)
		}
	}
	// Input values are checked too, and their sum cannot wrap.
	bad := []types.UTXO{realUTXO(t, 0x10, 0, -1)}
	if _, err := BuildSendTransaction(bad, spk, 1_000_000_000, spk, types.RecommendedFeeRate); !errors.Is(err, ErrInvalidAmount) {
		t.Errorf("negative input accepted: %v", err)
	}
	huge := []types.UTXO{realUTXO(t, 0x10, 0, MaxMoney), realUTXO(t, 0x10, 1, MaxMoney)}
	if _, err := BuildSendTransaction(huge, spk, 1_000_000_000, spk, types.RecommendedFeeRate); !errors.Is(err, ErrInputOverflow) {
		t.Errorf("overflowing inputs accepted: %v", err)
	}
	if _, err := BuildSendTransaction(in, spk, 6_000_000_000, spk, types.RecommendedFeeRate); !errors.Is(err, ErrInsufficientFunds) {
		t.Errorf("insufficient funds not typed: %v", err)
	}
}

func TestBuildSendCapsFees(t *testing.T) {
	spk := ScriptP2WPKH(hash32(0x02))
	in := []types.UTXO{realUTXO(t, 0x10, 0, 100*types.ShorsPerSOQ)}
	// A fee-rate typo: 9,000,000 shors/vB would burn ~96 SOQ of a 100 SOQ input.
	if _, err := BuildSendTransaction(in, spk, 1_000_000_000, spk, 9_000_000); !errors.Is(err, ErrFeeTooHigh) {
		t.Errorf("fee-rate typo accepted: %v", err)
	}
	if _, err := BuildSendTransaction(in, spk, 1_000_000_000, spk, 0); err == nil {
		t.Error("zero fee rate accepted")
	}
	// Under the rate cap but over the absolute cap: the most inputs a payment
	// carries, at a high rate.
	many := make([]types.UTXO, 0, utxo.MaxInputsPerTX)
	for i := 0; i < utxo.MaxInputsPerTX; i++ {
		many = append(many, realUTXO(t, 0x10, uint32(i), 1_000_000_000))
	}
	if _, err := BuildSendTransaction(many, spk, 1_000_000_000, spk, MaxFeeRateShorsPerVB); !errors.Is(err, ErrFeeTooHigh) {
		t.Errorf("fee above MaxFeeShors accepted: %v", err)
	}
	// The largest payout at the recommended rate is fine.
	tr, err := BuildSendTransaction(many, spk, 1_000_000_000, spk, types.RecommendedFeeRate)
	if err != nil {
		t.Fatalf("%d-input payout at the recommended rate refused: %v", len(many), err)
	}
	fee := int64(len(many))*1_000_000_000 - tr.Outputs[0].Value - tr.Outputs[1].Value
	if fee > MaxFeeShors {
		t.Errorf("fee %d exceeds the cap the builder should have enforced", fee)
	}
	t.Logf("%d-input fee at %d shors/vB: %d sat", len(many), types.RecommendedFeeRate, fee)
}

// BuildSignedTransaction is BuildAndSign with the transaction kept, so the
// change output can be read where BuildAndSign returns only bytes: same
// inputs and outputs, same txid, and the change is what the bytes carry.
func TestBuildSignedTransactionMatchesBuildAndSign(t *testing.T) {
	// Both one-call forms verify every input before returning, so the signer
	// must be a real key; fixed material fails verification (TestVerifyInputRefusesFixedMaterial).
	signer, pairs := realKeys(t, 1)
	inputs := []types.UTXO{{TxID: displayTxID, Vout: 0, Value: 5_000_000_000, Address: pairs[0].Address}}
	recipient, change := ScriptP2WPKH(hash32(0x02)), ScriptP2WPKH(hash32(0x03))
	tr, err := BuildSignedTransaction(inputs, recipient, 1_000_000_000, change, 1000, signer)
	if err != nil {
		t.Fatal(err)
	}
	rawHex, txid, err := BuildAndSign(inputs, recipient, 1_000_000_000, change, 1000, signer)
	if err != nil {
		t.Fatal(err)
	}
	// Signing is hedged, so the two witnesses differ byte for byte; the txid
	// covers everything but the witness and the serialized size is fixed.
	if tr.TxID() != txid || len(tr.SerializeHex()) != len(rawHex) {
		t.Fatal("the two one-call forms built different transactions")
	}
	if len(tr.Outputs) != 2 || tr.Outputs[1].Value <= 0 || tr.Outputs[1].Value >= 4_000_000_000 {
		t.Fatalf("change output not readable off the transaction: %+v", tr.Outputs)
	}
	if got := tr.Outputs[0].Value; got != 1_000_000_000 {
		t.Fatalf("recipient output %d", got)
	}
}
