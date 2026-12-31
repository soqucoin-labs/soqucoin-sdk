package otherchain

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// Refund builds on the value of the output the node holds, as Redeem does,
// not on the caller's Lock.Value, and sends nothing for an output the node
// no longer holds or one that does not pay to the contract. On the Soqucoin
// side htlc.Refund reads the output the same way.
func TestRefundBuildsOnTheOutputTheNodeHolds(t *testing.T) {
	f := newFixture(t, Bitcoin)
	refund := func(l Lock, gettxout func([]interface{}) (interface{}, error)) (*fakeNode, error) {
		n := onChain(&fakeNode{answers: map[string]func([]interface{}) (interface{}, error){
			"gettxout":           gettxout,
			"sendrawtransaction": echoID,
		}}, regtestAt(f, int64(f.lock.Contract.LockTime)))
		_, err := Refund(context.Background(), n, f.p, l, f.refund, f.payTo, testRate, nil)
		return n, err
	}

	held := f.lock
	held.Value = 100_000_700
	want, _ := BuildRefund(f.p, held, f.refund, f.payTo, testRate)
	for _, value := range []int64{5_000_000_000, 99_999_000} {
		l := f.lock
		l.Value = value
		n, err := refund(l, txout(t, f, 6, "1.00000700", nil))
		if err != nil {
			t.Fatalf("a Lock.Value of %d: %v", value, err)
		}
		if n.params["sendrawtransaction"][0] != txHex(t, want) {
			t.Errorf("a Lock.Value of %d: the refund was not built on the node's value", value)
		}
		if p := n.params["gettxout"]; len(p) != 3 || p[0] != f.lock.OutPoint.TxID || p[1] != f.lock.OutPoint.Index || p[2] != false {
			t.Errorf("gettxout %v", p)
		}
	}

	other := f.lock.Contract
	other.SecretHash[0] ^= 1
	otherScript, _ := other.OutputScript(f.p, P2SH)
	for name, c := range map[string]struct {
		answer func([]interface{}) (interface{}, error)
		want   error
	}{
		"spent":             {fixed(json.RawMessage("null")), ErrSpent},
		"another script":    {txout(t, f, 6, "1.0", otherScript), ErrWrongScript},
		"a value in floats": {txout(t, f, 6, "1e8", nil), nil},
	} {
		n, err := refund(f.lock, c.answer)
		if err == nil || (c.want != nil && !errors.Is(err, c.want)) || called(n, "sendrawtransaction") {
			t.Errorf("%s: got %v after %v, want %v with nothing sent", name, err, n.calls, c.want)
		}
	}

	noScript := f.lock
	noScript.Contract.LockTime = 0
	if n, err := refund(noScript, txout(t, f, 6, "1.0", nil)); err == nil || called(n, "gettxout") {
		t.Errorf("a contract that forms no script: got %v after %v, want a refusal before the output is read", err, n.calls)
	}
}
