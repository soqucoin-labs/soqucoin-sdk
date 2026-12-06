// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package rpc

import (
	"context"
	"errors"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// The fields of getmempoolentry as the node prints them: the two fees in SOQ,
// the descendant fees in shors, the sizes in virtual bytes (soqucoin
// src/rpc/blockchain.cpp, entryToJSON).
func TestGetMempoolEntryReadsTheNodesFields(t *testing.T) {
	reply := ok(`{"size":1397,"fee":0.01398000,"modifiedfee":0.01398001,"time":1,"height":96,` +
		`"descendantcount":2,"descendantsize":2427,"descendantfees":2700000,"ancestorcount":1,"ancestorsize":1397,"ancestorfees":1398000,"depends":[]}`)
	var asked []interface{}
	c, _ := rpcServer(t, func(method string, params []interface{}) string {
		if method != "getmempoolentry" {
			t.Errorf("method %q, want getmempoolentry", method)
		}
		asked = params
		return reply
	})
	got, err := c.GetMempoolEntry(context.Background(), "ab")
	if err != nil {
		t.Fatal(err)
	}
	want := MempoolEntry{Size: 1397, Fee: 1_398_000, ModifiedFee: 1_398_001, DescendantCount: 2, DescendantSize: 2427, DescendantFees: 2_700_000}
	if got == nil || *got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	if len(asked) != 1 || asked[0] != "ab" {
		t.Errorf("params %v, want the id alone", asked)
	}

	// prioritisetransaction can take a fee below zero, and the node prints
	// modifiedfee as fee + delta without a floor.
	reply = ok(`{"size":1397,"fee":0.01398000,"modifiedfee":-0.00100000,"descendantcount":1,"descendantsize":1397,"descendantfees":-100000}`)
	got, err = c.GetMempoolEntry(context.Background(), "ab")
	if err != nil || got == nil || got.ModifiedFee != -100_000 || got.DescendantFees != -100_000 {
		t.Errorf("a modified fee below zero: got %+v, %v; want -100,000 shors", got, err)
	}
}

// A transaction the mempool does not hold is a nil entry; every other error
// of the node is an error, and a reply without a field is refused.
func TestGetMempoolEntryOfATransactionNotHeld(t *testing.T) {
	for _, c := range []struct {
		name, reply string
		nilEntry    bool
		want        error
	}{
		{"not in the mempool", `{"result":null,"error":{"code":-5,"message":"Transaction not in mempool"},"id":1}`, true, nil},
		{"warming up", `{"result":null,"error":{"code":-28,"message":"Loading"},"id":1}`, true, ErrTransient},
		{"no descendant fees", ok(`{"size":1,"fee":0.0001,"modifiedfee":0.0001,"descendantcount":1,"descendantsize":1}`), true, types.ErrAmountFormat},
		{"no size", ok(`{"fee":0.0001,"modifiedfee":0.0001,"descendantcount":1,"descendantsize":1,"descendantfees":1}`), true, types.ErrAmountFormat},
		{"a fee that is not the node's decimal form", ok(`{"size":1,"fee":"x","modifiedfee":0.0001,"descendantcount":1,"descendantsize":1,"descendantfees":1}`), true, errors.New("any")},
	} {
		client, _ := rpcServer(t, func(string, []interface{}) string { return c.reply })
		got, err := client.GetMempoolEntry(context.Background(), "ab")
		switch {
		case c.want == nil && (err != nil || got != nil):
			t.Errorf("%s: got %+v and %v, want no entry and no error", c.name, got, err)
		case c.want != nil && (err == nil || got != nil):
			t.Errorf("%s: got %+v and %v, want an error", c.name, got, err)
		case c.want != nil && c.want.Error() != "any" && !errors.Is(err, c.want):
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}
