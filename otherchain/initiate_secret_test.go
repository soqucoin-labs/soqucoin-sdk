package otherchain

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
)

// payingWallet is a node on f's regtest chain whose wallet pays whatever
// address createrawtransaction names, with the amount asked.
func payingWallet(t *testing.T, f fixture) *fakeNode {
	t.Helper()
	n := &fakeNode{}
	n.answers = map[string]func([]interface{}) (interface{}, error){
		"createrawtransaction": fixed("00"),
		"fundrawtransaction":   fixed(map[string]string{"hex": "01"}),
		"signrawtransactionwithwallet": func([]interface{}) (interface{}, error) {
			var outs []TxOut
			for addr, amount := range n.params["createrawtransaction"][1].(map[string]json.Number) {
				units, err := baseUnits(amount)
				if err != nil {
					return nil, err
				}
				outs = append(outs, TxOut{Value: units, Script: p2shScriptOf(t, addr)})
			}
			return map[string]interface{}{"complete": true, "hex": txHex(t, &Tx{
				Inputs:  []TxIn{{Prev: OutPoint{TxID: strings.Repeat("cd", 32)}}},
				Outputs: outs,
			})}, nil
		},
		"sendrawtransaction": echoID,
	}
	return onChain(n, regtestAt(f, 100))
}

// C2: the funder's refund needs the contract script, and the script holds
// the secret's hash. A process that dies once the funding has reached the
// node, before it holds the secret, cannot rebuild the script: the refund is
// lost with the claim. The caller stores the secret before the call; the
// process dies inside sendrawtransaction, and the caller has only what it
// stored.
func TestInitiateSendsOnlyAFundingWhoseSecretTheCallerHolds(t *testing.T) {
	f := newFixture(t, Bitcoin)
	c := f.lock.Contract
	n := payingWallet(t, f)
	var funded []byte
	n.answers["sendrawtransaction"] = func(p []interface{}) (interface{}, error) {
		tx, err := parseHex(p[0].(string))
		if err != nil {
			return nil, err
		}
		funded = tx.Outputs[0].Script
		panic("the process dies with the funding sent")
	}
	var stored [][32]byte
	func() {
		defer func() { _ = recover() }()
		secret := NewSecret()
		stored = append(stored, secret)
		_, _ = Initiate(context.Background(), n, f.p, secret, c.ClaimKeyHash, c.RefundKeyHash, 1_000, c.LockTime, nil)
	}()
	if funded == nil {
		t.Fatal("no funding was sent")
	}
	for _, s := range stored {
		held := c
		held.SecretHash = sha256.Sum256(s[:])
		if script, err := held.OutputScript(f.p, P2SH); err == nil && bytes.Equal(script, funded) {
			return
		}
	}
	t.Fatalf("a funding to %x reached the node and the caller holds none of the secrets it stored (%d)", funded, len(stored))
}
