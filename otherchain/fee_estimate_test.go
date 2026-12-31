package otherchain

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
)

// estimating gives n an estimatesmartfee answer of body.
func estimating(n *fakeNode, body string) *fakeNode {
	n.answers["estimatesmartfee"] = fixed(json.RawMessage(body))
	return n
}

// claimNode is a node at height 100 that holds f's output at its depth.
func claimNode(t *testing.T, f fixture) *fakeNode {
	t.Helper()
	return onChain(&fakeNode{answers: map[string]func([]interface{}) (interface{}, error){
		"gettxout":           txout(t, f, MinDepth(f.p.chain), "1.0", nil),
		"sendrawtransaction": echoID,
	}}, regtestAt(f, 100))
}

func redeemAt(t *testing.T, n *fakeNode, f fixture, rate int64) (string, error) {
	t.Helper()
	return Redeem(context.Background(), n, f.p, f.lock, f.secret, f.claim, f.payTo, rate, lockpair.MinInclusion(lockpair.Chain(f.p.chain)), nil)
}

// Redeem at a rate of zero sends the claim at the node's estimate, asked in
// each chain's form; on Dogecoin an estimate below the block template's floor
// pays the floor. An estimate found for the chain's MinInclusion blocks, and
// one at the chain's ceiling, are taken. Refund and Raise at zero send what
// they send at the estimate given as the rate.
func TestRateZeroTakesTheNodesEstimate(t *testing.T) {
	conservative := []interface{}{2, "CONSERVATIVE"}
	for _, c := range []struct {
		name, answer string
		chain        Chain
		args         []interface{}
		rate         int64
	}{
		{"Bitcoin", `{"feerate":0.00012345,"blocks":2}`, Bitcoin, conservative, 12_345},
		{"Bitcoin, found for 3 blocks", `{"feerate":0.00012345,"blocks":3}`, Bitcoin, conservative, 12_345},
		{"Bitcoin, at the ceiling", `{"feerate":0.01000000,"blocks":2}`, Bitcoin, conservative, 1_000_000},
		{"Litecoin", `{"feerate":0.00054321,"blocks":2}`, Litecoin, conservative, 54_321},
		{"Litecoin, at the ceiling", `{"feerate":0.01,"blocks":6}`, Litecoin, conservative, 1_000_000},
		{"Dogecoin, below the floor", `{"feerate":0.00500000,"blocks":2}`, Dogecoin, []interface{}{2}, 1_000_000},
		{"Dogecoin, above the floor, found for 10 blocks", `{"feerate":0.02000001,"blocks":10}`, Dogecoin, []interface{}{2}, 2_000_001},
		{"Dogecoin, at the ceiling", `{"feerate":1.00000000,"blocks":2}`, Dogecoin, []interface{}{2}, 100_000_000},
	} {
		f := newFixture(t, c.chain)
		n := estimating(claimNode(t, f), c.answer)
		if _, err := redeemAt(t, n, f, 0); err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		want, err := BuildClaim(f.p, f.lock, f.secret, f.claim, f.payTo, c.rate)
		if err != nil {
			t.Fatal(err)
		}
		if n.params["sendrawtransaction"][0] != txHex(t, want) {
			t.Errorf("%s: the claim sent is not BuildClaim's at %d", c.name, c.rate)
		}
		if !reflect.DeepEqual(n.params["estimatesmartfee"], c.args) {
			t.Errorf("%s: estimatesmartfee %v, want %v", c.name, n.params["estimatesmartfee"], c.args)
		}
	}

	f := newFixture(t, Bitcoin)
	g := newFixture(t, Litecoin)
	lock := int64(f.lock.Contract.LockTime)
	claim, _ := BuildClaim(f.p, f.lock, f.secret, f.claim, f.payTo, testRate)
	gClaim, _ := BuildClaim(g.p, g.lock, g.secret, g.claim, g.payTo, testRate)
	const estimate, rate = `{"feerate":0.00100000,"blocks":2}`, 100_000
	for name, step := range map[string]func(n *fakeNode, rate int64) (string, error){
		"Refund": func(n *fakeNode, rate int64) (string, error) {
			return Refund(context.Background(), n, f.p, f.lock, f.refund, f.payTo, rate, nil)
		},
		"Raise on Bitcoin": func(n *fakeNode, rate int64) (string, error) {
			return Raise(context.Background(), n, f.p, f.lock, idOfTx(t, claim), f.claim, rate, nil)
		},
		"Raise on Litecoin": func(n *fakeNode, rate int64) (string, error) {
			return Raise(context.Background(), n, g.p, g.lock, idOfTx(t, gClaim), g.claim, rate, nil)
		},
	} {
		node := func() *fakeNode {
			if name == "Refund" {
				return mempoolNode(t, f, lock, "1.0", nil)
			}
			if name == "Raise on Litecoin" {
				return mempoolNode(t, g, lock, "1.0", nil, gClaim)
			}
			return mempoolNode(t, f, lock, "1.0", nil, claim)
		}
		given := node()
		if _, err := step(given, rate); err != nil {
			t.Fatalf("%s at %d: %v", name, rate, err)
		}
		n := estimating(node(), estimate)
		if _, err := step(n, 0); err != nil {
			t.Fatalf("%s at zero: %v", name, err)
		}
		if !called(n, "estimatesmartfee") || called(given, "estimatesmartfee") {
			t.Errorf("%s: the estimate asked at zero %v, at a given rate %v", name, called(n, "estimatesmartfee"), called(given, "estimatesmartfee"))
		}
		if n.params["sendrawtransaction"][0] != given.params["sendrawtransaction"][0] {
			t.Errorf("%s at zero did not send what it sends at %d", name, rate)
		}
	}
	// A raise at an estimate the claim already pays sends nothing.
	n := estimating(mempoolNode(t, g, lock, "1.0", nil, gClaim), `{"feerate":0.00010001,"blocks":2}`)
	if _, err := Raise(context.Background(), n, g.p, g.lock, idOfTx(t, gClaim), g.claim, 0, nil); !errors.Is(err, ErrRaised) || called(n, "sendrawtransaction") {
		t.Errorf("a raise at the rate paid: %v after %v", err, n.calls)
	}
}

// An estimate the package does not use is refused with ErrEstimate, and a
// node that fails to answer with its own error; neither sends anything. A
// negative rate is refused while an estimate is on offer, by Raise before the
// node is asked.
func TestNoUsableEstimateSendsNothing(t *testing.T) {
	const noData = `{"errors":["Insufficient data or no feerate found"],"blocks":2}`
	for _, c := range []struct {
		name, answer string
		chain        Chain
		want         error
	}{
		{"Bitcoin, errors", `{"errors":["Insufficient data or no feerate found"],"blocks":0}`, Bitcoin, ErrEstimate},
		{"Litecoin, errors", noData, Litecoin, ErrEstimate},
		{"Bitcoin, a feerate and errors", `{"feerate":0.0001,"errors":["x"],"blocks":2}`, Bitcoin, ErrEstimate},
		{"Bitcoin, no feerate", `{"blocks":2}`, Bitcoin, ErrEstimate},
		{"Dogecoin, no data", `{"feerate":-1,"blocks":25}`, Dogecoin, ErrEstimate},
		{"Litecoin, zero", `{"feerate":0.00000000,"blocks":2}`, Litecoin, ErrEstimate},
		{"Bitcoin, an exponent", `{"feerate":1e-05,"blocks":2}`, Bitcoin, ErrEstimate},
		{"Bitcoin, nine places", `{"feerate":0.000100001,"blocks":2}`, Bitcoin, ErrEstimate},
		{"Bitcoin, found for 4 blocks", `{"feerate":0.0001,"blocks":4}`, Bitcoin, ErrEstimate},
		{"Litecoin, found for 7 blocks", `{"feerate":0.0001,"blocks":7}`, Litecoin, ErrEstimate},
		{"Dogecoin, found for 11 blocks", `{"feerate":0.01,"blocks":11}`, Dogecoin, ErrEstimate},
		{"Bitcoin, found for 0 blocks", `{"feerate":0.0001,"blocks":0}`, Bitcoin, ErrEstimate},
		{"Bitcoin, no blocks", `{"feerate":0.0001}`, Bitcoin, ErrEstimate},
		{"Bitcoin, above the ceiling", `{"feerate":0.01000001,"blocks":2}`, Bitcoin, ErrEstimate},
		{"Litecoin, above the ceiling", `{"feerate":0.01000001,"blocks":2}`, Litecoin, ErrEstimate},
		{"Dogecoin, above the ceiling", `{"feerate":1.00000001,"blocks":2}`, Dogecoin, ErrEstimate},
		{"Bitcoin, not an object", `"0.0001"`, Bitcoin, nil},
	} {
		f := newFixture(t, c.chain)
		n := estimating(claimNode(t, f), c.answer)
		_, err := redeemAt(t, n, f, 0)
		if err == nil || (c.want != nil && !errors.Is(err, c.want)) || called(n, "sendrawtransaction") {
			t.Errorf("%s: got %v after %v, want %v and nothing sent", c.name, err, n.calls, c.want)
		}
	}

	f := newFixture(t, Bitcoin)
	n := claimNode(t, f)
	n.answers["estimatesmartfee"] = func([]interface{}) (interface{}, error) { return nil, errors.New("fake node: down") }
	if _, err := redeemAt(t, n, f, 0); err == nil || errors.Is(err, ErrEstimate) || called(n, "sendrawtransaction") {
		t.Errorf("a node that fails: %v after %v", err, n.calls)
	}
	n = estimating(claimNode(t, f), `{"feerate":0.0001,"blocks":2}`)
	if _, err := redeemAt(t, n, f, -1); err == nil || called(n, "sendrawtransaction") {
		t.Errorf("Redeem at -1: %v after %v", err, n.calls)
	}

	lock := int64(f.lock.Contract.LockTime)
	claim, _ := BuildClaim(f.p, f.lock, f.secret, f.claim, f.payTo, testRate)
	n = estimating(mempoolNode(t, f, lock, "1.0", nil), noData)
	if _, err := Refund(context.Background(), n, f.p, f.lock, f.refund, f.payTo, 0, nil); !errors.Is(err, ErrEstimate) || called(n, "sendrawtransaction") {
		t.Errorf("Refund: %v after %v", err, n.calls)
	}
	n = estimating(mempoolNode(t, f, lock, "1.0", nil, claim), noData)
	if _, err := Raise(context.Background(), n, f.p, f.lock, idOfTx(t, claim), f.claim, 0, nil); !errors.Is(err, ErrEstimate) || called(n, "sendrawtransaction") {
		t.Errorf("Raise: %v after %v", err, n.calls)
	}
	n = estimating(mempoolNode(t, f, lock, "1.0", nil, claim), `{"feerate":0.0001,"blocks":2}`)
	if _, err := Raise(context.Background(), n, f.p, f.lock, idOfTx(t, claim), f.claim, -1, nil); err == nil || len(n.calls) != 0 {
		t.Errorf("Raise at -1: %v after %v", err, n.calls)
	}
}

// On Bitcoin Raise bounds what the node's figures can make it pay: an
// incremental rate above the chain's ceiling is refused; at a rate of zero a
// replacement the node would take only above the ceiling is refused with
// ErrEstimate, and at a given rate it is sent; and a waiting claim whose fee
// would make the replacement's arithmetic leave int64 is refused. No
// refusal sends.
func TestRaiseOnBitcoinBoundsTheReplacement(t *testing.T) {
	f := newFixture(t, Bitcoin)
	lock := int64(f.lock.Contract.LockTime)
	claim, _ := BuildClaim(f.p, f.lock, f.secret, f.claim, f.payTo, testRate)
	raise := func(n *fakeNode, waiting *Tx, rate int64) error {
		_, err := Raise(context.Background(), n, f.p, f.lock, idOfTx(t, waiting), f.claim, rate, nil)
		return err
	}
	incremental := func(n *fakeNode, figure string) *fakeNode {
		n.answers["getmempoolinfo"] = fixed(json.RawMessage(`{"incrementalrelayfee":` + figure + `}`))
		return n
	}

	n := incremental(mempoolNode(t, f, lock, "1.0", nil, claim), "0.01")
	if err := raise(n, claim, 20_000); err != nil || !called(n, "sendrawtransaction") {
		t.Fatalf("an incremental rate at the ceiling: %v", err)
	}
	for _, rate := range []int64{0, 20_000} {
		n = estimating(incremental(mempoolNode(t, f, lock, "1.0", nil, claim), "0.01000001"), `{"feerate":0.0002,"blocks":2}`)
		if err := raise(n, claim, rate); err == nil || called(n, "sendrawtransaction") {
			t.Errorf("an incremental rate above the ceiling, at %d: %v after %v", rate, err, n.calls)
		}
	}

	// Waiting at 500,000, with the node's increment at the ceiling, the
	// replacement needs about 1,500,000 per 1,000 bytes.
	high, _ := BuildClaim(f.p, f.lock, f.secret, f.claim, f.payTo, 500_000)
	n = estimating(incremental(mempoolNode(t, f, lock, "1.0", nil, high), "0.01"), `{"feerate":0.01,"blocks":2}`)
	if err := raise(n, high, 0); !errors.Is(err, ErrEstimate) || called(n, "sendrawtransaction") {
		t.Errorf("a replacement above the ceiling at rate zero: %v after %v", err, n.calls)
	}
	n = incremental(mempoolNode(t, f, lock, "1.0", nil, high), "0.01")
	if err := raise(n, high, 1_000_000); err != nil || !called(n, "sendrawtransaction") {
		t.Errorf("a replacement above the ceiling at a given rate: %v", err)
	}

	// A relayer's copy of the claim with its selector as a six-byte push,
	// five bytes more than OP_1, is larger than the size BuildClaim prices. At the largest rate Raise takes
	// for the copy's size, and a copy that pays one unit less than that, the
	// replacement's fee in thousandths of a unit would leave int64; wrapped,
	// it would fall back to the rate given and pay less than the copy.
	copied := *claim
	selector := []byte{opPushData4, 1, 0, 0, 0, 1}
	copied.Inputs = []TxIn{{Prev: claim.Inputs[0].Prev, Sequence: claimSequence,
		ScriptSig: scriptSig(make([]byte, 72), f.claim.PublicKey(), append(pushData(f.secret[:]), selector...), f.contract)}}
	size := int64(len(must(t, copied.Bytes)))
	rate := (math.MaxInt64 - 999) / size
	paid := (size*rate+999)/1000 - 1
	copied.Outputs = []TxOut{{Value: 100_000_000, Script: claim.Outputs[0].Script}}
	n = mempoolNode(t, f, lock, string(coins(paid+100_000_000)), nil, &copied)
	if err := raise(n, &copied, rate); err == nil || called(n, "sendrawtransaction") {
		t.Errorf("a fee past int64: %v after %v", err, n.calls)
	}
}

func must(t *testing.T, f func() ([]byte, error)) []byte {
	t.Helper()
	b, err := f()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
