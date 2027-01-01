// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package htlc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

func (w *world) ahead(t *testing.T) *tx.Transaction {
	t.Helper()
	tr, err := BuildClaimAhead(w.p, w.funded, w.payee.addr, testFeeRate, w.m, w.payee.addr)
	if err != nil {
		t.Fatalf("BuildClaimAhead: %v", err)
	}
	return tr
}

// resign signs tr again with the payee's key, as handSpend does, with the
// empty item where the secret goes.
func (w *world) resign(t *testing.T, tr *tx.Transaction) {
	t.Helper()
	w.handSpend(t, tr, w.payee, []byte{}, []byte{0x01})
}

func TestAddSecretRefusesWhatIsNotTheSecret(t *testing.T) {
	w := newWorld(t)
	tr := w.ahead(t)
	wrong := w.preimage
	wrong[31] ^= 1
	for name, secret := range map[string][]byte{
		"one bit changed": wrong[:],
		"no secret":       nil,
		"31 bytes":        w.preimage[:31],
		"33 bytes":        append(bytes.Clone(w.preimage[:]), 0),
		"32 zero bytes":   make([]byte, 32),
		"the hash itself": w.p.Hash[:],
	} {
		got, err := AddSecret(tr, w.p, w.funded, secret)
		if !errors.Is(err, ErrPreimage) || got != nil {
			t.Errorf("%s: got %v, %v; want ErrPreimage and no claim", name, got, err)
		}
		if err != nil {
			holdsNoItem(t, name, err, [][]byte{w.preimage[:]})
		}
	}
	// A preimage of the hash at another length is no secret of the contract.
	p := w.p
	p.Hash = sha256.Sum256(w.preimage[:31])
	if _, err := AddSecret(tr, p, w.funded, w.preimage[:31]); !errors.Is(err, ErrPreimage) {
		t.Errorf("a preimage of 31 bytes: got %v, want ErrPreimage", err)
	}
}

func TestAddSecretRefusesEachOtherCopy(t *testing.T) {
	w := newWorld(t)
	good := w.ahead(t)
	other := w.p
	other.LockHeight++
	payScript := good.Outputs[0].ScriptPubKey
	otherScript := mustScript(t, other)

	cases := []struct {
		name   string
		change func(tr *tx.Transaction)
		want   error
	}{
		{"a second output, signed", func(tr *tx.Transaction) {
			tr.Outputs[0].Value -= 1_000_000
			tr.AddOutput(1_000_000, payScript)
			w.resign(t, tr)
		}, ErrSpendForm},
		{"no output, signed", func(tr *tx.Transaction) { tr.Outputs = nil; w.resign(t, tr) }, ErrSpendForm},
		{"more paid than the output holds, signed", func(tr *tx.Transaction) {
			tr.Outputs[0].Value = testFundedValue + 1
			w.resign(t, tr)
		}, ErrSpendForm},
		{"nothing paid, signed", func(tr *tx.Transaction) { tr.Outputs[0].Value = 0; w.resign(t, tr) }, ErrSpendForm},
		{"a negative amount, signed", func(tr *tx.Transaction) { tr.Outputs[0].Value = -1; w.resign(t, tr) }, ErrSpendForm},
		{"another transaction's output, signed", func(tr *tx.Transaction) { tr.Inputs[0].TxID[0] ^= 1; w.resign(t, tr) }, ErrSpendForm},
		{"another output of the transaction, signed", func(tr *tx.Transaction) { tr.Inputs[0].Vout++; w.resign(t, tr) }, ErrSpendForm},
		{"another contract's script", func(tr *tx.Transaction) { tr.Inputs[0].WitnessData[4] = otherScript }, ErrSpendForm},
		{"a second input", func(tr *tx.Transaction) { tr.Inputs = append(tr.Inputs, tr.Inputs[0]) }, ErrSpendForm},
		{"no input", func(tr *tx.Transaction) { tr.Inputs = nil }, ErrSpendForm},
		{"the place already holds the secret", func(tr *tx.Transaction) {
			tr.Inputs[0].WitnessData[2] = bytes.Clone(w.preimage[:])
		}, ErrSpendForm},
		{"the place holds one zero byte", func(tr *tx.Transaction) { tr.Inputs[0].WitnessData[2] = []byte{0} }, ErrSpendForm},
		{"a second place for the secret", func(tr *tx.Transaction) {
			d := tr.Inputs[0].WitnessData
			tr.Inputs[0].WitnessData = append([][]byte{d[0], d[1], {}}, d[2:]...)
		}, ErrSpendForm},
		{"no place for the secret", func(tr *tx.Transaction) {
			d := tr.Inputs[0].WitnessData
			tr.Inputs[0].WitnessData = append([][]byte{d[0], d[1]}, d[3:]...)
		}, ErrSpendForm},
		{"the refund's selector", func(tr *tx.Transaction) { tr.Inputs[0].WitnessData[3] = []byte{} }, ErrSpendForm},
		{"an output changed after signing", func(tr *tx.Transaction) { tr.Outputs[0].Value-- }, tx.ErrSignature},
		{"signed by a stranger", func(tr *tx.Transaction) { w.handSpend(t, tr, w.stranger, []byte{}, []byte{0x01}) }, ErrWrongKey},
	}
	for _, c := range cases {
		tr := clone(good)
		c.change(tr)
		if got, err := AddSecret(tr, w.p, w.funded, w.preimage[:]); !errors.Is(err, c.want) || got != nil {
			t.Errorf("%s: got %v, want %v and no claim", c.name, err, c.want)
		}
	}
	if _, err := AddSecret(nil, w.p, w.funded, w.preimage[:]); !errors.Is(err, ErrSpendForm) {
		t.Errorf("no copy: %v", err)
	}
	if _, err := AddSecret(w.refund(t), w.p, w.funded, w.preimage[:]); !errors.Is(err, ErrSpendForm) {
		t.Errorf("a refund: %v", err)
	}
	// AddSecret would refuse it later as well, so the check is read itself.
	if err := verifyAhead(w.refund(t), w.p, w.funded.Value); !errors.Is(err, ErrSpendForm) {
		t.Errorf("a refund as a claim signed ahead: %v", err)
	}
	if _, err := AddSecret(w.claim(t), w.p, w.funded, w.preimage[:]); !errors.Is(err, ErrSpendForm) {
		t.Errorf("a finished claim: %v", err)
	}
	bad := w.funded
	bad.TxID = "zz"
	if got, err := AddSecret(good, w.p, bad, w.preimage[:]); err == nil || got != nil {
		t.Errorf("a funded output with no identifier: got %v, %v", got, err)
	}
}

// A copy names its contract in the script it carries. With the right script
// put in by hand, the signature still covers the terms it was made for.
func TestAddSecretRefusesASignatureOverOtherTerms(t *testing.T) {
	w := newWorld(t)
	for name, change := range map[string]func(*Params){
		"another lock height": func(p *Params) { p.LockHeight++ },
		"another payer":       func(p *Params) { p.PayerKeyHash = w.stranger.kh },
	} {
		p := w.p
		change(&p)
		tr, err := BuildClaimAhead(p, w.funded, w.payee.addr, testFeeRate, w.m, w.payee.addr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := AddSecret(tr, w.p, w.funded, w.preimage[:]); !errors.Is(err, ErrSpendForm) {
			t.Errorf("%s: a copy for another contract: got %v, want ErrSpendForm", name, err)
		}
		tr.Inputs[0].WitnessData[4] = mustScript(t, w.p)
		if _, err := AddSecret(tr, w.p, w.funded, w.preimage[:]); !errors.Is(err, tx.ErrSignature) {
			t.Errorf("%s, the right script put in: got %v, want tx.ErrSignature", name, err)
		}
	}
	// The digest holds the funded value, so one shor more or less fails.
	for _, d := range []int64{-1, 1} {
		funded := w.funded
		funded.Value += d
		if _, err := AddSecret(w.ahead(t), w.p, funded, w.preimage[:]); !errors.Is(err, tx.ErrSignature) {
			t.Errorf("a funded value off by %d: got %v, want tx.ErrSignature", d, err)
		}
	}
}

func TestTheAheadFeeLimitIsForBuildClaimAheadAlone(t *testing.T) {
	if MaxAheadFeeRate != 1_000_000 || MaxAheadFeeShors != 100*types.ShorsPerSOQ {
		t.Fatalf("limits of %d shors/vB and %d shors", MaxAheadFeeRate, MaxAheadFeeShors)
	}
	if tx.MaxFeeRateShorsPerVB != 100_000 || tx.MaxFeeShors != 2*types.ShorsPerSOQ {
		t.Fatalf("package tx's limits are %d shors/vB and %d shors", tx.MaxFeeRateShorsPerVB, tx.MaxFeeShors)
	}
	w := newWorld(t)
	w.funded.Value = 100 * types.ShorsPerSOQ
	s := &counting{inner: w.m}
	ahead := func(rate int64) (*tx.Transaction, error) {
		return BuildClaimAhead(w.p, w.funded, w.payee.addr, rate, s, w.payee.addr)
	}
	tr, err := ahead(MaxAheadFeeRate)
	if err != nil {
		t.Fatalf("at MaxAheadFeeRate: %v", err)
	}
	if fee := w.funded.Value - tr.Outputs[0].Value; fee != LargestClaimVSize*MaxAheadFeeRate {
		t.Errorf("a fee of %d at MaxAheadFeeRate, want %d", fee, LargestClaimVSize*MaxAheadFeeRate)
	}
	if _, err := AddSecret(tr, w.p, w.funded, w.preimage[:]); err != nil {
		t.Errorf("AddSecret on a copy at MaxAheadFeeRate: %v", err)
	}

	s.signs = 0
	refused := map[string]func() (*tx.Transaction, error){
		"a copy above MaxAheadFeeRate": func() (*tx.Transaction, error) { return ahead(MaxAheadFeeRate + 1) },
		"a claim above package tx's rate": func() (*tx.Transaction, error) {
			return BuildClaim(w.p, w.funded, w.preimage, w.payee.addr, tx.MaxFeeRateShorsPerVB+1, s, w.payee.addr)
		},
		"a claim at MaxAheadFeeRate": func() (*tx.Transaction, error) {
			return BuildClaim(w.p, w.funded, w.preimage, w.payee.addr, MaxAheadFeeRate, s, w.payee.addr)
		},
		"a refund at MaxAheadFeeRate": func() (*tx.Transaction, error) {
			return BuildRefund(w.p, w.funded, w.payer.addr, MaxAheadFeeRate, s, w.payer.addr)
		},
	}
	for name, build := range refused {
		if got, err := build(); !errors.Is(err, tx.ErrFeeTooHigh) || got != nil {
			t.Errorf("%s: got %v, want tx.ErrFeeTooHigh", name, err)
		}
	}
	if s.signs != 0 {
		t.Errorf("the signer was asked %d times for a refused spend", s.signs)
	}

	// The contract's size keeps the fee below MaxAheadFeeShors at every rate
	// taken, so that limit is read at the check itself.
	if err := checkAheadFee(MaxAheadFeeShors, MaxAheadFeeRate); err != nil {
		t.Errorf("a fee of MaxAheadFeeShors: %v", err)
	}
	if err := checkAheadFee(MaxAheadFeeShors+1, MaxAheadFeeRate); !errors.Is(err, tx.ErrFeeTooHigh) {
		t.Errorf("one shor above MaxAheadFeeShors: got %v, want tx.ErrFeeTooHigh", err)
	}
}

// The copy is the claim with an empty item for the secret: the same outputs,
// so the fee is that of the finished claim, and the same transaction id.
func TestAClaimSignedAheadIsTheClaimWithoutItsSecret(t *testing.T) {
	w := newWorld(t)
	claim, tr := w.claim(t), w.ahead(t)
	items := tr.Inputs[0].WitnessData
	if len(items) != claimItems || items[secretItem] == nil || len(items[secretItem]) != 0 {
		t.Fatalf("%d items, the third of %d bytes", len(items), len(items[secretItem]))
	}
	if tr.Outputs[0].Value != claim.Outputs[0].Value || tr.TxID() != claim.TxID() {
		t.Errorf("the copy pays %d as %s, the claim %d as %s", tr.Outputs[0].Value, tr.TxID(), claim.Outputs[0].Value, claim.TxID())
	}
	if err := VerifySpend(tr, w.p, w.funded.Value); !errors.Is(err, ErrSpendForm) {
		t.Errorf("VerifySpend on the copy: got %v, want ErrSpendForm", err)
	}

	before := tr.SerializeHex()
	full, err := AddSecret(tr, w.p, w.funded, w.preimage[:])
	if err != nil {
		t.Fatal(err)
	}
	if tr.SerializeHex() != before {
		t.Error("AddSecret changed the copy it was given")
	}
	if err := VerifySpend(full, w.p, w.funded.Value); err != nil {
		t.Errorf("VerifySpend on the full claim: %v", err)
	}
	if full.TxID() != tr.TxID() || !bytes.Equal(full.Inputs[0].WitnessData[secretItem], w.preimage[:]) {
		t.Error("the full claim has another identifier or another secret")
	}
	if n := len(full.SerializeHex()) - len(before); n != 64 {
		t.Errorf("the secret adds %d digits, want 64", n)
	}

	// Read back from its bytes a copy has no value and no output script; the
	// funded output and the terms give them.
	parsed, err := tx.DeserializeHex(before)
	if err != nil {
		t.Fatal(err)
	}
	again, err := AddSecret(parsed, w.p, w.funded, w.preimage[:])
	if err != nil {
		t.Fatalf("a copy read from its bytes: %v", err)
	}
	if again.SerializeHex() != full.SerializeHex() {
		t.Error("a copy read from its bytes gives another claim")
	}
	if parsed.Inputs[0].Value != 0 || parsed.Inputs[0].ScriptPubKey != nil {
		t.Error("AddSecret changed the input it was given")
	}
	secret := bytes.Clone(w.preimage[:])
	if again, err = AddSecret(parsed, w.p, w.funded, secret); err != nil {
		t.Fatal(err)
	}
	secret[0] ^= 1
	tr.Outputs[0].ScriptPubKey[5] ^= 1
	tr.Inputs[0].WitnessData[0][5] ^= 1
	for _, c := range []*tx.Transaction{again, full} {
		if err := VerifySpend(c, w.p, w.funded.Value); err != nil {
			t.Errorf("the claim shares a slice with the secret or the copy it was made from: %v", err)
		}
	}
	if full.Inputs[0].Address != w.payee.addr {
		t.Errorf("the claim's input has the address %q, want the copy's", full.Inputs[0].Address)
	}
}

func TestBuildClaimAheadRefusesBeforeTheSignerIsAsked(t *testing.T) {
	w := newWorld(t)
	bad := w.p
	bad.LockHeight = 0
	poor := w.funded
	poor.Value = 1_000_000
	for name, c := range map[string]struct {
		p        Params
		funded   types.UTXO
		to, from string
		rate     int64
		want     error
	}{
		"the payer's key":   {w.p, w.funded, w.payer.addr, w.payer.addr, testFeeRate, ErrWrongKey},
		"another network":   {w.p, w.funded, w.elsewhere.addr, w.payee.addr, testFeeRate, ErrDestination},
		"a rate of zero":    {w.p, w.funded, w.payee.addr, w.payee.addr, 0, tx.ErrInvalidAmount},
		"less than the fee": {w.p, poor, w.payee.addr, w.payee.addr, testFeeRate, tx.ErrInsufficientFunds},
		"no lock height":    {bad, w.funded, w.payee.addr, w.payee.addr, testFeeRate, nil},
	} {
		s := &counting{inner: w.m}
		got, err := BuildClaimAhead(c.p, c.funded, c.to, c.rate, s, c.from)
		if err == nil || got != nil || (c.want != nil && !errors.Is(err, c.want)) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
		if s.signs != 0 {
			t.Errorf("%s: the signer was asked", name)
		}
	}
	// What a faulty signer returns is not handed out.
	if got, err := BuildClaimAhead(w.p, w.funded, w.payee.addr, testFeeRate, overOther{w.m}, w.payee.addr); !errors.Is(err, tx.ErrSignature) || got != nil {
		t.Errorf("a signature of another digest: got %v, want tx.ErrSignature", err)
	}
}

// overOther signs another digest than the one it is asked for.
type overOther struct{ tx.Signer }

func (o overOther) Sign(a string, d []byte) ([]byte, error) {
	d = bytes.Clone(d)
	d[0] ^= 1
	return o.Signer.Sign(a, d)
}

// aheadFile is testdata/claims_ahead.json: claims signed ahead for the test
// contract, and each one after its secret was added. A program in another
// language that reads the form can test itself on it. Signing is randomised,
// so the bytes are one run's; UPDATE_VECTORS=1 writes another.
type aheadFile struct {
	Source string       `json:"source"`
	Claims []aheadClaim `json:"claims"`
}

type aheadClaim struct {
	Chain         string `json:"chain"`
	Secret        string `json:"secret"`
	Hash          string `json:"hash"`
	ClaimKeyHash  string `json:"claim_hash"`
	RefundKeyHash string `json:"refund_hash"`
	LockTime      uint32 `json:"lock_time"`
	TxID          string `json:"txid"`
	Vout          uint32 `json:"vout"`
	Value         int64  `json:"value"`
	FeeRate       int64  `json:"fee_rate"`
	OutputValue   int64  `json:"output_value"`
	OutputScript  string `json:"output_script"`
	Ahead         string `json:"ahead"`
	AheadID       string `json:"ahead_id"`
	Claim         string `json:"claim"`
	ClaimID       string `json:"claim_id"`
}

// aheadFunding is the funding of the vectors. Its bytes read backwards are
// another identifier, so a reader that takes the wrong order fails.
const aheadFunding = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

// writeAheadVectors writes the file anew at the recommended rate, at one above
// the limit of package tx and at MaxAheadFeeRate.
func writeAheadVectors(t *testing.T, path string) {
	t.Helper()
	w := newWorld(t)
	w.funded.TxID, w.funded.Value = aheadFunding, 10_000*types.ShorsPerSOQ
	file := aheadFile{Source: "BuildClaimAhead and AddSecret of this package on the contract of its tests; no node was asked"}
	for _, rate := range []int64{types.RecommendedFeeRate, 100_001, MaxAheadFeeRate} {
		ahead, err := BuildClaimAhead(w.p, w.funded, w.payee.addr, rate, w.m, w.payee.addr)
		if err != nil {
			t.Fatal(err)
		}
		full, err := AddSecret(ahead, w.p, w.funded, w.preimage[:])
		if err != nil {
			t.Fatal(err)
		}
		file.Claims = append(file.Claims, aheadClaim{
			Chain: "soqucoin", Secret: hex.EncodeToString(w.preimage[:]), Hash: hex.EncodeToString(w.p.Hash[:]),
			ClaimKeyHash: hex.EncodeToString(w.p.PayeeKeyHash[:]), RefundKeyHash: hex.EncodeToString(w.p.PayerKeyHash[:]),
			LockTime: uint32(w.p.LockHeight), TxID: w.funded.TxID, Vout: w.funded.Vout, Value: w.funded.Value, FeeRate: rate,
			OutputValue: ahead.Outputs[0].Value, OutputScript: hex.EncodeToString(ahead.Outputs[0].ScriptPubKey),
			Ahead: ahead.SerializeHex(), AheadID: ahead.TxID(), Claim: full.SerializeHex(), ClaimID: full.TxID(),
		})
	}
	raw, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func hash32(t *testing.T, s string) [32]byte {
	t.Helper()
	b := unhex(t, s)
	if len(b) != 32 {
		t.Fatalf("%q is not 32 bytes", s)
	}
	return [32]byte(b)
}

func TestClaimsSignedAheadAreTheVectors(t *testing.T) {
	path := filepath.Join("testdata", "claims_ahead.json")
	if os.Getenv("UPDATE_VECTORS") == "1" {
		writeAheadVectors(t, path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var file aheadFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Claims) != 3 {
		t.Fatalf("%d claims, want 3", len(file.Claims))
	}
	for _, v := range file.Claims {
		if v.TxID != aheadFunding {
			t.Errorf("at %d shors/vB: funding %s, want %s", v.FeeRate, v.TxID, aheadFunding)
		}
		p := Params{Hash: hash32(t, v.Hash), PayeeKeyHash: hash32(t, v.ClaimKeyHash), PayerKeyHash: hash32(t, v.RefundKeyHash), LockHeight: Height(v.LockTime)}
		ahead, err := tx.DeserializeHex(v.Ahead)
		if err != nil {
			t.Fatal(err)
		}
		secret := hash32(t, v.Secret)
		full, err := AddSecret(ahead, p, types.UTXO{TxID: v.TxID, Vout: v.Vout, Value: v.Value}, secret[:])
		if err != nil {
			t.Errorf("at %d shors/vB: %v", v.FeeRate, err)
			continue
		}
		if full.SerializeHex() != v.Claim || full.TxID() != v.ClaimID || ahead.TxID() != v.AheadID || v.AheadID != v.ClaimID {
			t.Errorf("at %d shors/vB: other bytes or another identifier", v.FeeRate)
		}
		if want := v.Value - LargestClaimVSize*v.FeeRate; v.OutputValue != want || full.Outputs[0].Value != want {
			t.Errorf("at %d shors/vB: pays %d, want %d", v.FeeRate, full.Outputs[0].Value, want)
		}
	}
}
