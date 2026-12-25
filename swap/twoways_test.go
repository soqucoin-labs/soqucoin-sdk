// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// The regtest genesis hash of Litecoin Core v0.21.5.8.
const litecoinRegtest = "530827f38f93b43ed12af0b3ad25a288dc02ed74d6d7857862df51fc56c416f9"

// fill returns n bytes that start at first and count up.
func fill(first byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = first + byte(i)
	}
	return b
}

// sampleTerms are terms of a swap of Soqucoin for Litecoin on regtest: the
// initiator locks 250 SOQ, the responder 0.5 LTC.
func sampleTerms() Terms {
	return Terms{
		Version: 1,
		Hash:    sha256.Sum256([]byte("the secret of the sample terms")),
		Initiator: Lock{
			Side:          Side{Chain: lockpair.Soqucoin, Network: types.Regtest.GenesisHash, Amount: 25_000_000_000},
			ClaimKeyHash:  fill(0x10, 32),
			RefundKeyHash: fill(0x40, 32),
			LockHeight:    1_400,
		},
		Responder: Lock{
			Side:          Side{Chain: lockpair.Litecoin, Network: litecoinRegtest, Amount: 50_000_000},
			ClaimKeyHash:  fill(0x70, 20),
			RefundKeyHash: fill(0xa0, 20),
			LockHeight:    620,
		},
	}
}

// TestOneMessageTwoWays is the attack on a parser: bytes that one reader takes
// for the terms and another for different terms, or for the same terms under
// another identifier. Each variant is JSON that the standard library's reader
// accepts, and for each the test states what that reader finds, so the variant
// is a real second reading and not noise. ParseTerms refuses every one.
func TestOneMessageTwoWays(t *testing.T) {
	want := sampleTerms()
	canonical, err := want.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseTerms(canonical)
	if err != nil {
		t.Fatalf("the canonical bytes are refused: %v", err)
	}
	again, err := got.Encode()
	if err != nil || !bytes.Equal(again, canonical) {
		t.Fatalf("the canonical bytes do not come back: %s, %v", again, err)
	}
	s := string(canonical)
	amount := `"amount":"25000000000"`
	if strings.Count(s, amount) != 1 || !strings.HasPrefix(s, `{"hash":"`) {
		t.Fatalf("the sample does not have the form the variants are cut from: %s", s)
	}

	// laxAmount is the initiator's amount as a reader finds it that keeps
	// the last of two equal keys and matches a key in any case.
	laxAmount := func(b []byte) string {
		var m struct {
			Initiator struct {
				Amount json.RawMessage `json:"amount"`
			} `json:"initiator_lock"`
		}
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("the variant is not JSON, so it shows nothing: %v\n%s", err, b)
		}
		return string(m.Initiator.Amount)
	}

	for _, v := range []struct {
		name string
		msg  string
		// lax is the initiator's amount a lax reader finds.
		lax string
	}{
		{"a second amount after the first", strings.Replace(s, amount, amount+`,"amount":"1"`, 1), `"1"`},
		{"a second amount before the first", strings.Replace(s, amount, `"amount":"1",`+amount, 1), `"25000000000"`},
		{"a key in capitals beside the real one", strings.Replace(s, amount, amount+`,"AMOUNT":"1"`, 1), `"1"`},
		{"an escape in a key", strings.Replace(s, amount, `"\u0061mount":"25000000000"`, 1), `"25000000000"`},
		{"an escape in a value", strings.Replace(s, amount, `"amount":"2500000000\u0030"`, 1), `"2500000000\u0030"`},
		{"the amount as a number", strings.Replace(s, amount, `"amount":25000000000`, 1), `25000000000`},
		{"a space after a colon", strings.Replace(s, amount, `"amount": "25000000000"`, 1), `"25000000000"`},
		{"a line end at the end", s + "\n", `"25000000000"`},
		{"an unknown field", strings.Replace(s, amount, amount+`,"asset":"x"`, 1), `"25000000000"`},
		{"the version as 1.0", strings.Replace(s, `"version":1}`, `"version":1.0}`, 1), `"25000000000"`},
		{"the version as 1e0", strings.Replace(s, `"version":1}`, `"version":1e0}`, 1), `"25000000000"`},
		{"the version first", `{"version":1,` + strings.TrimSuffix(s[1:], `,"version":1}`) + "}", `"25000000000"`},
		{"a hash in capitals", strings.Replace(s, s[9:73], strings.ToUpper(s[9:73]), 1), `"25000000000"`},
		{"an amount with a leading zero", strings.Replace(s, amount, `"amount":"025000000000"`, 1), `"025000000000"`},
		{"an amount with a sign", strings.Replace(s, amount, `"amount":"+25000000000"`, 1), `"+25000000000"`},
	} {
		if v.msg == s {
			t.Fatalf("%s: the variant is the canonical message", v.name)
		}
		if lax := laxAmount([]byte(v.msg)); lax != v.lax {
			t.Errorf("%s: a lax reader finds the amount %s, the test states %s", v.name, lax, v.lax)
		}
		if _, err := ParseTerms([]byte(v.msg)); !errors.Is(err, ErrMessage) {
			t.Errorf("%s: ParseTerms returned %v, want ErrMessage\n%s", v.name, err, v.msg)
		}
	}
}
