// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package rpc

import (
	"context"
	"errors"
	"strconv"
	"strings"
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

// MempoolSpender reads getrawmempool and asks getrawtransaction only for an
// entry of at least the least size: a spend with further inputs, or with a
// parent in the mempool, may be the one. It returns the one that spends the
// output, passes over one that left the mempool between the two reads, and
// returns nil when none spends it.
func TestMempoolSpenderReadsOnlyTheEntriesThatCanSpendTheOutput(t *testing.T) {
	const out = "aa00000000000000000000000000000000000000000000000000000000000000"
	entry := func(size int, depends string) string {
		return `{"size":` + strconv.Itoa(size) + `,"fee":0.01667000,"modifiedfee":0.01667000,"descendantcount":1,"descendantsize":` +
			strconv.Itoa(size) + `,"descendantfees":1667000,"depends":[` + depends + `]}`
	}
	pool := ok(`{"01":` + entry(500, ``) + `,"02":` + entry(1389, `"ff"`) + `,"03":` + entry(1389, ``) +
		`,"04":` + entry(1389, ``) + `,"05":` + entry(1389, ``) + `,"06":` + entry(2400, `"ff"`) + `}`)
	var fetched []string
	c, _ := rpcServer(t, func(method string, params []interface{}) string {
		switch method {
		case "getrawmempool":
			if len(params) != 1 || params[0] != true {
				t.Errorf("getrawmempool params %v, want verbose", params)
			}
			return pool
		case "getrawtransaction":
			id, _ := params[0].(string)
			fetched = append(fetched, id)
			switch id {
			case "03":
				return `{"result":null,"error":{"code":-5,"message":"No such mempool transaction"},"id":1}`
			case "02", "04":
				return ok(`{"hex":"0400","vin":[{"txid":"` + out + `","vout":0}]}`)
			case "05":
				return ok(`{"hex":"0500","vin":[{"txid":"` + strings.Repeat("bb", 32) + `","vout":1}]}`)
			default:
				return ok(`{"hex":"0600","vin":[{"txid":"ff","vout":0},{"txid":"` + strings.ToUpper(out) + `","vout":1}]}`)
			}
		}
		t.Errorf("method %q", method)
		return ok(`null`)
	})
	got, err := c.MempoolSpender(context.Background(), out, 1, 1000)
	if err != nil {
		t.Fatal(err)
	}
	want := MempoolEntry{Size: 2400, Fee: 1_667_000, ModifiedFee: 1_667_000, DescendantCount: 1, DescendantSize: 2400, DescendantFees: 1_667_000}
	if got == nil || got.TxID != "06" || got.Hex != "0600" || got.Entry != want {
		t.Errorf("got %+v, want 06 with its bytes and entry", got)
	}
	if strings.Join(fetched, ",") != "02,03,04,05,06" {
		t.Errorf("getrawtransaction asked for %v, want 02 to 06: every entry of at least the least size", fetched)
	}

	fetched = nil
	if got, err := c.MempoolSpender(context.Background(), out, 2, 1000); err != nil || got != nil {
		t.Errorf("an output no entry spends: got %+v and %v, want nil and no error", got, err)
	}
	pool = `{"result":null,"error":{"code":-28,"message":"Loading"},"id":1}`
	if _, err := c.MempoolSpender(context.Background(), out, 1, 1000); !errors.Is(err, ErrTransient) {
		t.Errorf("a node warming up: got %v, want ErrTransient", err)
	}
}
