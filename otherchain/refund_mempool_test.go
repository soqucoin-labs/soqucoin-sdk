package otherchain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

// A refund signals replacement (refundSequence), so a refund that waits at
// too low a rate is raised by a second Refund at a higher rate. Refund reads
// the output from the confirmed set: a spend of it waiting in the mempool,
// the first refund included, does not stop the second. A funding spent in a
// block is refused with ErrSpent and one not yet confirmed with ErrShallow,
// nothing sent in either case.
func TestRefundRaisesARefundThatWaits(t *testing.T) {
	for _, chain := range []Chain{Bitcoin, Litecoin, Dogecoin} {
		t.Run(string(chain), func(t *testing.T) {
			f := newFixture(t, chain)
			confirmed := txout(t, f, 6, "1.00000700", nil)
			pending := txout(t, f, 0, "1.00000700", nil)
			none := fixed(json.RawMessage("null"))
			// gettxout answers from the confirmed set, or with the mempool
			// counted when its third parameter is true.
			node := func(set, withMempool func([]interface{}) (interface{}, error)) *fakeNode {
				return onChain(&fakeNode{answers: map[string]func([]interface{}) (interface{}, error){
					"gettxout": func(p []interface{}) (interface{}, error) {
						if len(p) != 3 {
							return nil, fmt.Errorf("fake node: gettxout %v", p)
						}
						if p[2] == true {
							return withMempool(p)
						}
						return set(p)
					},
					"sendrawtransaction": echoID,
				}}, regtestAt(f, int64(f.lock.Contract.LockTime)))
			}

			// The first refund waits in the mempool: the confirmed set holds
			// the output, the mempool view has it spent.
			n := node(confirmed, none)
			held := f.lock
			held.Value = 100_000_700
			higher := int64(10 * testRate)
			id, err := Refund(context.Background(), n, f.p, f.lock, f.refund, f.payTo, higher, nil)
			if err != nil {
				t.Fatalf("a second Refund at a higher rate while the first waits: %v", err)
			}
			want, err := BuildRefund(f.p, held, f.refund, f.payTo, higher)
			if err != nil {
				t.Fatal(err)
			}
			if n.params["sendrawtransaction"][0] != txHex(t, want) {
				t.Error("the second refund was not built at the higher rate on the node's value")
			}
			if wantID, _ := want.ID(); id != wantID {
				t.Errorf("identifier %s, want %s", id, wantID)
			}

			for name, c := range map[string]struct {
				set, withMempool func([]interface{}) (interface{}, error)
				want             error
			}{
				"spent in a block":        {none, none, ErrSpent},
				"not yet confirmed":       {none, pending, ErrShallow},
				"another script, set":     {txout(t, f, 6, "1.0", []byte{0x51}), none, ErrWrongScript},
				"another script, mempool": {none, txout(t, f, 0, "1.0", []byte{0x51}), ErrWrongScript},
			} {
				n := node(c.set, c.withMempool)
				_, err := Refund(context.Background(), n, f.p, f.lock, f.refund, f.payTo, higher, nil)
				if !errors.Is(err, c.want) || called(n, "sendrawtransaction") {
					t.Errorf("%s: got %v after %v, want %v with nothing sent", name, err, n.calls, c.want)
				}
			}
		})
	}
}
