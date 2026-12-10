package otherchain

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
)

// bitcoinTakes is what Bitcoin Core asks of a claim of size bytes that pays
// fee, sent in place of a waiting spend of the weight given whose entry
// names paid as the fees of it and of all below it. The claim pays those
// fees and the incremental rate for its own size (PaysForRBF,
// src/policy/rbf.cpp at v32.1). Its rate is above paid over the waiting
// spend's size: that gives the higher feerate diagram 32.1 asks
// (ImprovesFeerateDiagram), and is the rule of 30.0 and earlier
// (PaysMoreThanConflicts).
func bitcoinTakes(fee, size, paid, weight, incremental int64) bool {
	return fee-paid >= (incremental*size+999)/1000 && fee*weight > 4*paid*size
}

// leastTaken is the least fee bitcoinTakes accepts, found by counting up.
func leastTaken(size, paid, weight, incremental int64) int64 {
	fee := paid
	for !bitcoinTakes(fee, size, paid, weight, incremental) {
		fee++
	}
	return fee
}

// spentBy makes waiting the spend of f's output in n's mempool: the node
// names it, and holds an entry for it of the weight and the fees given, at
// the incremental rate given in base units per 1,000 bytes.
func spentBy(t *testing.T, n *fakeNode, f fixture, waiting *Tx, weight, paid, incremental int64) *fakeNode {
	t.Helper()
	id := idOfTx(t, waiting)
	n.answers["gettxspendingprevout"] = func(p []interface{}) (interface{}, error) {
		at := p[0].([]map[string]interface{})
		if len(at) != 1 || at[0]["txid"] != f.lock.OutPoint.TxID || at[0]["vout"] != f.lock.OutPoint.Index {
			t.Fatalf("gettxspendingprevout %v", p)
		}
		return []interface{}{map[string]interface{}{"txid": f.lock.OutPoint.TxID, "vout": f.lock.OutPoint.Index, "spendingtxid": id}}, nil
	}
	n.answers["getmempoolentry"] = func(p []interface{}) (interface{}, error) {
		if p[0] != id {
			return nil, &rpc.Error{Code: rpc.CodeInvalidAddressOrKey, Message: "Transaction not in mempool"}
		}
		// base is the waiting spend's own fee; the package is to read the sum.
		return json.RawMessage(fmt.Sprintf(`{"vsize":%d,"weight":%d,"fees":{"base":0.00000001,"modified":0.00000001,"descendant":%s}}`, (weight+3)/4, weight, coins(paid))), nil
	}
	n.answers["getmempoolinfo"] = fixed(json.RawMessage(`{"incrementalrelayfee":` + string(coins(incremental)) + `}`))
	return n
}

// claimAt is the claim BuildClaim signs for f's lock, worth value, at rate.
func claimAt(t *testing.T, f fixture, value, rate int64) *Tx {
	t.Helper()
	l := f.lock
	l.Value = value
	tx, err := BuildClaim(f.p, l, f.secret, f.claim, f.payTo, rate)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

// On a fake Bitcoin node the funder's refund waits in the mempool from the
// lock height on. The claimer's secret is public, and Bitcoin Core 32.1 takes
// a claim that pays more in the refund's place. Redeem has no answer there
// but a refusal. RedeemPublicSecret sends a claim the node's rule takes: at
// the least rate that does, or at the rate given when that is higher.
func TestRedeemPublicSecretReplacesAWaitingRefundOnBitcoin(t *testing.T) {
	f := newFixture(t, Bitcoin)
	ctx := context.Background()
	lock := int64(f.lock.Contract.LockTime)
	refund, err := BuildRefund(f.p, f.lock, f.refund, f.payTo, testRate)
	if err != nil {
		t.Fatal(err)
	}
	weight := 4 * int64(len(must(t, refund.Bytes)))
	fee := f.lock.Value - refund.Outputs[0].Value
	priced, err := claimSize(f.lock, f.secret, f.claim, f.payTo)
	if err != nil {
		t.Fatal(err)
	}
	// A waiting spend of twice the claim's size, whose fees and the node's
	// increment for the claim come to 1,000,000 per 1,000 bytes of the claim,
	// the chain's ceiling, and one that pays one unit less.
	atCeiling := priced*1000 - (100*priced+999)/1000

	for _, c := range []struct {
		name         string
		tip          int64
		weight, paid int64 // of the waiting spend's entry
		incremental  int64
		rate         int64 // given to the call; zero takes the estimate
		estimate     int64
		lifted       bool // the claim pays what the node asks, above the rate
	}{
		{"the builder's refund at the lock height", lock, weight, fee, 100, testRate, 0, true},
		{"past the lock height", lock + 20, weight, fee, 100, testRate, 0, true},
		{"a refund with a child that pays for it", lock, weight, fee + 40_000, 100, testRate, 0, true},
		{"a refund of twice the claim's size", lock, 8 * priced, fee, 100, 1_000, 0, true},
		{"an incremental rate of 1,000", lock, 8 * priced, fee, 1_000, 1_000, 0, true},
		{"a rate above what the node asks", lock, weight, fee, 100, 50 * testRate, 0, false},
		{"a rate of zero and an estimate below what the node asks", lock, weight, fee, 100, 0, 2_000, true},
		{"a rate of zero and an estimate above it", lock, weight, fee, 100, 0, 50_000, false},
		{"what the node asks is the ceiling", lock, 8 * priced, atCeiling, 100, testRate, 0, true},
		{"one unit below the ceiling", lock, 8 * priced, atCeiling - 1, 100, testRate, 0, true},
	} {
		n := spentBy(t, mempoolNode(t, f, c.tip, "1.0", nil, refund), f, refund, c.weight, c.paid, c.incremental)
		rate := c.rate
		if rate == 0 {
			rate = c.estimate
			estimating(n, fmt.Sprintf(`{"feerate":%s,"blocks":2}`, coins(c.estimate)))
		}
		if _, err := Redeem(ctx, n, f.p, f.lock, f.secret, f.claim, f.payTo, c.rate, 3); err == nil || called(n, "sendrawtransaction") {
			t.Fatalf("%s: Redeem: got %v after %v, want a refusal and nothing sent", c.name, err, n.calls)
		}
		id, err := RedeemPublicSecret(ctx, n, f.p, f.lock, f.secret, f.claim, f.payTo, c.rate)
		if err != nil {
			t.Errorf("%s: %v after %v", c.name, err, n.calls)
			continue
		}
		sent := sentTx(t, n)
		if got, err := SecretFromScriptSig(sent.Inputs[0].ScriptSig, f.lock.Contract.SecretHash); err != nil || got != f.secret || id != idOfTx(t, sent) {
			t.Errorf("%s: the transaction sent is not the claim returned: %v", c.name, err)
		}
		paid, size := f.lock.Value-sent.Outputs[0].Value, int64(len(must(t, sent.Bytes)))
		if !bitcoinTakes(paid, size, c.paid, c.weight, c.incremental) {
			t.Errorf("%s: the node keeps the refund: the claim pays %d for %d bytes over fees of %d at weight %d", c.name, paid, size, c.paid, c.weight)
		}
		ask := (leastTaken(priced, c.paid, c.weight, c.incremental)*1000 + priced - 1) / priced
		if (ask > rate) != c.lifted {
			t.Fatalf("%s: the node asks %d and the rate is %d: the case is not the one named", c.name, ask, rate)
		}
		if want := claimAt(t, f, f.lock.Value, max(rate, ask)); txHex(t, sent) != txHex(t, want) {
			t.Errorf("%s: the claim pays %d, want %d: the rate %d or the node's %d, whichever is higher", c.name, paid, f.lock.Value-want.Outputs[0].Value, rate, ask)
		}
	}
}

// With no spend of the output waiting, RedeemPublicSecret sends the claim
// BuildClaim signs, on each chain, with the tip inside the margin Redeem
// keeps, at the lock height and past it. It asks no mempool question then. A
// rate of zero pays the node's estimate.
func TestRedeemPublicSecretSendsInsideTheMarginAndPastTheLockHeight(t *testing.T) {
	ctx := context.Background()
	for _, chain := range []Chain{Bitcoin, Litecoin, Dogecoin} {
		f := newFixture(t, chain)
		lock := int64(f.lock.Contract.LockTime)
		at := func(tip int64) *fakeNode {
			return onChain(&fakeNode{answers: map[string]func([]interface{}) (interface{}, error){
				"gettxout":           txout(t, f, MinDepth(chain), "1.0", nil),
				"sendrawtransaction": echoID,
			}}, regtestAt(f, tip))
		}
		for _, tip := range []int64{lock - 1, lock, lock + 100} {
			n := at(tip)
			if _, err := Redeem(ctx, n, f.p, f.lock, f.secret, f.claim, f.payTo, testRate, 10); !errors.Is(err, ErrLockTooNear) {
				t.Fatalf("%s at %d: Redeem: got %v, want ErrLockTooNear", chain, tip, err)
			}
			id, err := RedeemPublicSecret(ctx, n, f.p, f.lock, f.secret, f.claim, f.payTo, testRate)
			if err != nil {
				t.Errorf("%s at %d: %v after %v", chain, tip, err, n.calls)
				continue
			}
			if want := claimAt(t, f, f.lock.Value, testRate); txHex(t, sentTx(t, n)) != txHex(t, want) || id != idOfTx(t, want) {
				t.Errorf("%s at %d: the transaction sent is not BuildClaim's at the rate", chain, tip)
			}
			if called(n, "gettxspendingprevout") || called(n, "getmempoolentry") {
				t.Errorf("%s at %d: the mempool was asked with no spend waiting: %v", chain, tip, n.calls)
			}
		}
		// 300,001 on Bitcoin and Litecoin; below Dogecoin's floor of 1,000,000.
		n := estimating(at(lock), `{"feerate":0.00300001,"blocks":2}`)
		if _, err := RedeemPublicSecret(ctx, n, f.p, f.lock, f.secret, f.claim, f.payTo, 0); err != nil {
			t.Errorf("%s at a rate of zero: %v", chain, err)
		} else if want := claimAt(t, f, f.lock.Value, max(300_001, legs[chain].minRate)); txHex(t, sentTx(t, n)) != txHex(t, want) {
			t.Errorf("%s at a rate of zero: the claim does not pay the estimate", chain)
		}
	}
}

// Each refusal of RedeemPublicSecret sends nothing: a claim that waits on
// Bitcoin, any spend that waits on Litecoin or Dogecoin, a refund the node
// replaces only above the rate given and the ceiling, or at a fee the output
// cannot pay, and whatever Redeem refuses but the margin.
func TestRedeemPublicSecretRefusalsSendNothing(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, Bitcoin)
	lock := int64(f.lock.Contract.LockTime)
	refund, err := BuildRefund(f.p, f.lock, f.refund, f.payTo, testRate)
	if err != nil {
		t.Fatal(err)
	}
	weight := 4 * int64(len(must(t, refund.Bytes)))
	priced, err := claimSize(f.lock, f.secret, f.claim, f.payTo)
	if err != nil {
		t.Fatal(err)
	}
	redeem := func(n *fakeNode, g fixture, value, rate int64) error {
		l := g.lock
		l.Value = value
		_, err := RedeemPublicSecret(ctx, n, g.p, l, g.secret, g.claim, g.payTo, rate)
		return err
	}
	refused := func(name string, n *fakeNode, err, want error) {
		t.Helper()
		if err == nil || (want != nil && !errors.Is(err, want)) || called(n, "sendrawtransaction") {
			t.Errorf("%s: got %v after %v, want %v and nothing sent", name, err, n.calls, want)
		}
	}
	waiting := func(value, weight, paid int64) *fakeNode {
		return spentBy(t, mempoolNode(t, f, lock, string(coins(value)), nil, refund), f, refund, weight, paid, 100)
	}

	// A claim of the output waits: Raise raises it, and no second claim goes.
	claim := claimAt(t, f, f.lock.Value, testRate)
	n := spentBy(t, mempoolNode(t, f, lock, "1.0", nil, claim), f, claim, 4*priced, 3_400, 100)
	err = redeem(n, f, f.lock.Value, 20*testRate)
	refused("a claim waits", n, err, ErrClaimWaiting)
	if err != nil && !strings.Contains(err.Error(), idOfTx(t, claim)) || called(n, "getmempoolentry") {
		t.Errorf("a claim waits: %v after %v, want the claim named and no entry read", err, n.calls)
	}

	// On Litecoin and Dogecoin no call names the spend that waits.
	for _, chain := range []Chain{Litecoin, Dogecoin} {
		g := newFixture(t, chain)
		spend, err := BuildRefund(g.p, g.lock, g.refund, g.payTo, testRate)
		if err != nil {
			t.Fatal(err)
		}
		// deep holds g's output at the chain's depth; a mempool that holds a
		// transaction spends it.
		deep := func(txs ...*Tx) *fakeNode {
			n := mempoolNode(t, g, int64(g.lock.Contract.LockTime), "1.0", nil, txs...)
			n.answers["gettxout"] = func(p []interface{}) (interface{}, error) {
				if p[2] == true && len(txs) > 0 {
					return json.RawMessage("null"), nil
				}
				return txout(t, g, MinDepth(chain), "1.0", nil)(p)
			}
			return n
		}
		n := deep(spend)
		refused(string(chain)+", a spend waits", n, redeem(n, g, g.lock.Value, 20*testRate), ErrNoReplacement)
		if called(n, "gettxspendingprevout") || called(n, "getmempoolentry") || called(n, "estimatesmartfee") {
			t.Errorf("%s: asked %v", chain, n.calls)
		}
		other := g
		other.payTo = keyHashScript(g.refund.KeyHash())
		n = deep()
		refused(string(chain)+", a destination Raise cannot spend", n, redeem(n, other, g.lock.Value, testRate), ErrDestination)
	}

	// One unit above the ceiling the node's ask is refused, and paid when the
	// caller passes it.
	above := priced*1000 - (100*priced+999)/1000 + 1
	ask := (leastTaken(priced, above, 8*priced, 100)*1000 + priced - 1) / priced
	if ask <= 1_000_000 || ask > 1_000_010 {
		t.Fatalf("the case asks %d, want just above the ceiling", ask)
	}
	for _, rate := range []int64{testRate, 1_000_000, ask - 1} {
		n = waiting(f.lock.Value, 8*priced, above)
		err = redeem(n, f, f.lock.Value, rate)
		refused(fmt.Sprintf("the node asks %d, the rate is %d", ask, rate), n, err, ErrNoReplacement)
		if err != nil && !strings.Contains(err.Error(), fmt.Sprintf("only at %d per", ask)) {
			t.Errorf("the refusal does not name the rate %d: %v", ask, err)
		}
	}
	n = estimating(waiting(f.lock.Value, 8*priced, above), `{"feerate":0.01,"blocks":2}`)
	refused("the node asks above the ceiling, at a rate of zero", n, redeem(n, f, f.lock.Value, 0), ErrNoReplacement)
	n = waiting(f.lock.Value, 8*priced, above)
	if err := redeem(n, f, f.lock.Value, ask); err != nil {
		t.Errorf("the rate the refusal named: %v", err)
	} else if want := claimAt(t, f, f.lock.Value, ask); txHex(t, sentTx(t, n)) != txHex(t, want) {
		t.Errorf("the rate the refusal named: the claim does not pay it")
	}

	// A refund that pays 90,000: the claim pays more for its size, which an
	// output of that fee and the floor holds, and one unit less does not.
	ask = (leastTaken(priced, 90_000, weight, 100)*1000 + priced - 1) / priced
	holds := (priced*ask+999)/1000 + 546
	n = waiting(holds-1, weight, 90_000)
	refused("an output one unit short of the fee and the floor", n, redeem(n, f, holds-1, testRate), ErrNoReplacement)
	n = waiting(holds, weight, 90_000)
	if err := redeem(n, f, holds, testRate); err != nil {
		t.Errorf("an output of the fee and the floor: %v", err)
	} else if sent := sentTx(t, n); sent.Outputs[0].Value != 546 {
		t.Errorf("an output of the fee and the floor: the claim keeps %d, want 546", sent.Outputs[0].Value)
	}

	// What Redeem refuses, the margin apart.
	n = &fakeNode{}
	if err := redeem(n, f, f.lock.Value, -1); err == nil || len(n.calls) != 0 {
		t.Errorf("a negative rate: got %v after %v", err, n.calls)
	}
	n = mempoolNode(t, f, lock, "1.0", nil)
	n.answers["gettxout"] = fixed(json.RawMessage("null"))
	refused("a block spent the output", n, redeem(n, f, f.lock.Value, testRate), ErrSpent)
	n = waiting(f.lock.Value, weight, 3_000)
	n.answers["gettxout"] = func(p []interface{}) (interface{}, error) {
		if p[2] == true {
			return json.RawMessage("null"), nil
		}
		return txout(t, f, 5, "1.0", nil)(p)
	}
	refused("a spend waits and the funding is one short of the depth", n, redeem(n, f, f.lock.Value, testRate), ErrShallow)
	wrong := f
	wrong.secret[0] ^= 1
	n = waiting(f.lock.Value, weight, 3_000)
	refused("another secret", n, redeem(n, wrong, f.lock.Value, testRate), nil)

	// At a rate of zero a node with no estimate is refused as Redeem refuses
	// it, with no spend waiting and with a refund that waits.
	const noData = `{"errors":["Insufficient data or no feerate found"],"blocks":2}`
	n = estimating(mempoolNode(t, f, lock, "1.0", nil), noData)
	refused("no estimate at a rate of zero", n, redeem(n, f, f.lock.Value, 0), ErrEstimate)
	n = estimating(waiting(f.lock.Value, weight, 3_000), noData)
	refused("no estimate at a rate of zero, a refund waiting", n, redeem(n, f, f.lock.Value, 0), ErrEstimate)

	// Answers of the node the package does not build on.
	n = waiting(f.lock.Value, weight, 3_000)
	n.answers["getmempoolinfo"] = fixed(json.RawMessage(`{"incrementalrelayfee":0.01000001}`))
	err = redeem(n, f, f.lock.Value, testRate)
	refused("an incremental rate above the ceiling", n, err, nil)
	if errors.Is(err, ErrNoReplacement) {
		t.Errorf("an incremental rate above the ceiling: got %v, want the node's rate refused", err)
	}
	for name, entry := range map[string]string{
		"no weight":                  `{"fees":{"descendant":0.00003}}`,
		"a weight above a block's":   `{"weight":4000001,"fees":{"descendant":0.00003}}`,
		"no fees of the descendants": `{"weight":1220,"fees":{"base":0.00003}}`,
		"fees that are no amount":    `{"weight":1220,"fees":{"descendant":-0.00003}}`,
	} {
		n = waiting(f.lock.Value, weight, 3_000)
		n.answers["getmempoolentry"] = fixed(json.RawMessage(entry))
		err = redeem(n, f, f.lock.Value, testRate)
		refused("an entry with "+name, n, err, nil)
		if errors.Is(err, ErrNoReplacement) {
			t.Errorf("an entry with %s: got %v, want the answer refused", name, err)
		}
	}
	n = waiting(f.lock.Value, weight, 3_000)
	n.answers["getmempoolentry"] = func([]interface{}) (interface{}, error) {
		return nil, &rpc.Error{Code: rpc.CodeInvalidAddressOrKey, Message: "Transaction not in mempool"}
	}
	refused("an entry the node no longer holds", n, redeem(n, f, f.lock.Value, testRate), nil)

	// The largest fees whose product with the claim's size the package
	// counts, and one unit more: the first is a rate to refuse, the second no
	// figure at all.
	most := ((math.MaxInt64-priced)/1000 - (100*priced+999)/1000 - 1) / (4 * priced)
	n = waiting(f.lock.Value, 4, most)
	refused("the largest fees counted", n, redeem(n, f, f.lock.Value, testRate), ErrNoReplacement)
	n = waiting(f.lock.Value, 4, most+1)
	err = redeem(n, f, f.lock.Value, testRate)
	refused("fees past the largest counted", n, err, nil)
	if errors.Is(err, ErrNoReplacement) {
		t.Errorf("fees past the largest counted: got %v, want the figure refused", err)
	}
}

// The mempool can lose the spend between the two reads: the node then names
// none, and RedeemPublicSecret sends the claim at the rate.
func TestRedeemPublicSecretSendsWhenTheWaitingSpendIsGone(t *testing.T) {
	f := newFixture(t, Bitcoin)
	refund, err := BuildRefund(f.p, f.lock, f.refund, f.payTo, testRate)
	if err != nil {
		t.Fatal(err)
	}
	n := mempoolNode(t, f, int64(f.lock.Contract.LockTime), "1.0", nil, refund)
	if _, err := RedeemPublicSecret(context.Background(), n, f.p, f.lock, f.secret, f.claim, f.payTo, testRate); err != nil {
		t.Fatalf("%v after %v", err, n.calls)
	}
	if want := claimAt(t, f, f.lock.Value, testRate); txHex(t, sentTx(t, n)) != txHex(t, want) || called(n, "getmempoolentry") {
		t.Errorf("the claim is not BuildClaim's at the rate, or an entry was read: %v", n.calls)
	}
}

// falseSecretFixture is a Bitcoin lock on a secret that a script reads as
// false, 31 zero bytes and 0x80, the negative zero, and the refund of a
// funder that drew it: the secret stands as the selector of the refund
// branch, so the refund carries the secret and is no claim.
func falseSecretFixture(t *testing.T) (fixture, *Tx) {
	t.Helper()
	f := newFixture(t, Bitcoin)
	f.secret = [32]byte{31: 0x80}
	f.lock.Contract.SecretHash = sha256.Sum256(f.secret[:])
	contract, err := f.lock.Contract.Script()
	if err != nil {
		t.Fatal(err)
	}
	f.contract = contract
	to := keyHashScript(f.refund.KeyHash())
	refund := &Tx{
		Version:  spendVersion,
		Inputs:   []TxIn{{Prev: f.lock.OutPoint, Sequence: claimSequence}},
		Outputs:  []TxOut{{Value: f.lock.Value - 3_000, Script: to}},
		LockTime: f.lock.Contract.LockTime,
	}
	digest, err := SignatureHash(refund, 0, contract)
	if err != nil {
		t.Fatal(err)
	}
	refund.Inputs[0].ScriptSig = scriptSig(f.refund.Sign(digest), f.refund.PublicKey(), pushData(f.secret[:]), contract)
	if got, err := SecretFromScriptSig(refund.Inputs[0].ScriptSig, f.lock.Contract.SecretHash); err != nil || got != f.secret {
		t.Fatalf("the refund does not carry the secret: %v", err)
	}
	return f, refund
}

// A refund that carries the secret as its selector waits at the lock height.
// It pays the funder. Raise, given its identifier, signs no claim to its
// destination: it is not a claim. RedeemPublicSecret reads it as the refund
// it is and replaces it with a claim to the caller's script, and Refund, the
// funder's own call, does not take it for a claim.
func TestARefundThatCarriesTheSecretIsNoClaim(t *testing.T) {
	ctx := context.Background()
	f, refund := falseSecretFixture(t)
	lock := int64(f.lock.Contract.LockTime)
	weight := 4 * int64(len(must(t, refund.Bytes)))
	node := func() *fakeNode {
		return spentBy(t, mempoolNode(t, f, lock, "1.0", nil, refund), f, refund, weight, 3_000, 100)
	}

	n := node()
	id, err := Raise(ctx, n, f.p, f.lock, idOfTx(t, refund), f.claim, 20*testRate)
	if !errors.Is(err, ErrDescendants) || id != "" || called(n, "sendrawtransaction") {
		t.Fatalf("Raise of a refund that carries the secret: %q, %v after %v, want ErrDescendants and nothing sent", id, err, n.calls)
	}

	n = node()
	if _, err := RedeemPublicSecret(ctx, n, f.p, f.lock, f.secret, f.claim, f.payTo, testRate); err != nil {
		t.Fatalf("RedeemPublicSecret over a refund that carries the secret: %v after %v", err, n.calls)
	}
	sent := sentTx(t, n)
	if !bytes.Equal(sent.Outputs[0].Script, f.payTo) || bytes.Equal(sent.Outputs[0].Script, refund.Outputs[0].Script) {
		t.Errorf("the claim pays %x, want the caller's script", sent.Outputs[0].Script)
	}
	if claim, err := claimBranch(sent.Inputs[0].ScriptSig, f.contract); err != nil || !claim {
		t.Errorf("the transaction sent does not take the claim branch: %v", err)
	}

	n = node()
	if _, err := Refund(ctx, n, f.p, f.lock, f.refund, keyHashScript(f.refund.KeyHash()), 20*testRate); err != nil || !called(n, "sendrawtransaction") {
		t.Errorf("Refund over a refund of its own that carries the secret: %v after %v", err, n.calls)
	}
}

// claimBranch reads the item pushed just before the contract as OP_IF reads
// it: any byte that is not zero is true, but for 0x80 in the last place.
func TestClaimBranchReadsTheSelector(t *testing.T) {
	contract := []byte{opIf, opEndIf}
	sig, pub := make([]byte, 72), make([]byte, 33)
	for name, c := range map[string]struct {
		selector []byte // raw script
		claim    bool
	}{
		"OP_1":                          {[]byte{op1}, true},
		"OP_0":                          {[]byte{op0}, false},
		"OP_16":                         {[]byte{op16}, true},
		"OP_1NEGATE":                    {[]byte{op1Negate}, true},
		"a push of one":                 {[]byte{1, 1}, true},
		"a six-byte push of one":        {[]byte{opPushData4, 1, 0, 0, 0, 1}, true},
		"a push of zero":                {[]byte{1, 0}, false},
		"a push of the negative zero":   {[]byte{1, 0x80}, false},
		"two zero bytes":                {[]byte{2, 0, 0}, false},
		"zero and the negative zero":    {[]byte{2, 0, 0x80}, false},
		"0x80 before the last place":    {[]byte{2, 0x80, 0}, true},
		"a number other than zero":      {[]byte{2, 0, 1}, true},
		"32 bytes that read as false":   {pushData(append(make([]byte, 31), 0x80)), false},
		"32 bytes with one bit set":     {pushData(append(make([]byte, 31), 0x81)), true},
		"32 zero bytes, a secret unset": {pushData(make([]byte, 32)), false},
	} {
		got, err := claimBranch(scriptSig(sig, pub, c.selector, contract), contract)
		if err != nil || got != c.claim {
			t.Errorf("%s: got %v, %v, want %v", name, got, err, c.claim)
		}
	}
	for name, script := range map[string][]byte{
		"no contract at the end": scriptSig(sig, pub, []byte{op1}, []byte{opIf, opElse, opEndIf}),
		"the contract alone":     pushData(contract),
		"nothing":                nil,
		"a push cut short":       append(scriptSig(sig, pub, []byte{op1}, contract), 5, 1),
	} {
		if got, err := claimBranch(script, contract); err == nil || got {
			t.Errorf("%s: got %v, %v, want an error", name, got, err)
		}
	}
}
