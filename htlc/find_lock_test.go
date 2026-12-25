// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package htlc

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// paying writes the node's verbose form of a block with one coinbase and the
// given transactions, each an id followed by pairs of a script and a value in
// shors, one pair an output.
func paying(txs ...[]any) string {
	type vout struct {
		Value        json.Number `json:"value"`
		N            int         `json:"n"`
		ScriptPubKey struct {
			Hex string `json:"hex"`
		} `json:"scriptPubKey"`
	}
	type txn struct {
		TxID string `json:"txid"`
		Vout []vout `json:"vout"`
	}
	list := []txn{{TxID: strings.Repeat("c0", 32), Vout: []vout{{Value: "100000.00000000"}}}}
	for _, tx := range txs {
		t := txn{TxID: tx[0].(string)}
		for i := 1; i < len(tx); i += 2 {
			v := tx[i+1].(int64)
			o := vout{Value: json.Number(fmt.Sprintf("%d.%08d", v/types.ShorsPerSOQ, v%types.ShorsPerSOQ)), N: len(t.Vout)}
			o.ScriptPubKey.Hex = hex.EncodeToString(tx[i].([]byte))
			t.Vout = append(t.Vout, o)
		}
		list = append(list, t)
	}
	raw, _ := json.Marshal(map[string]any{"tx": list})
	return string(raw)
}

// The attack on the find: anyone who knows the script pays it less than the
// amount, before the real funding. That output is not the lock.
func TestFindLockPassesOverALowerValuePlacedFirst(t *testing.T) {
	b := newBench(t)
	script, err := b.p.OutputScript()
	if err != nil {
		t.Fatal(err)
	}
	other := append([]byte{0x51, 0x20}, b.payer.kh[:]...)
	amount := int64(testFundedValue)
	b.node.info.Blocks, b.node.info.Headers, b.node.genesis = 8, 8, types.Mainnet.GenesisHash
	b.node.blocks = map[int64]string{
		5: paying([]any{strings.Repeat("a1", 32), script, amount - 1}, []any{strings.Repeat("a2", 32), other, amount}),
		6: paying([]any{strings.Repeat("a3", 32), other, int64(7)}, []any{strings.Repeat("a4", 32), other, int64(9), script, amount}, []any{strings.Repeat("a5", 32), script, amount + 5}),
		7: paying(),
		8: paying(),
	}
	ctx := context.Background()
	lock, others, err := FindLock(ctx, b.node, types.Mainnet, b.terms, 5)
	if err != nil {
		t.Fatal(err)
	}
	if want := (Found{Output: types.UTXO{TxID: strings.Repeat("a4", 32), Vout: 1, Value: amount, Height: 6}, Block: "hash-6"}); !sameFound(lock, want) {
		t.Errorf("the lock is %+v, want %+v", lock, want)
	}
	if len(others) != 2 ||
		!sameFound(others[0], Found{Output: types.UTXO{TxID: strings.Repeat("a1", 32), Vout: 0, Value: amount - 1, Height: 5}, Block: "hash-5"}) ||
		!sameFound(others[1], Found{Output: types.UTXO{TxID: strings.Repeat("a5", 32), Vout: 0, Value: amount + 5, Height: 6}, Block: "hash-6"}) {
		t.Errorf("the others are %+v, want the lower value of block 5 and the second funding of block 6", others)
	}
	if fmt.Sprint(b.node.read) != "[5 6 7 8]" {
		t.Errorf("blocks read: %v, want 5 to 8", b.node.read)
	}

	// With no output of the amount nothing is the lock, and the outputs
	// that pay the script are still named.
	more := b.terms
	more.Amount = amount + 6
	b.node.asked = nil
	lock, others, err = FindLock(ctx, b.node, types.Mainnet, more, 5)
	if !errors.Is(err, ErrNoLock) || !sameFound(lock, Found{}) || len(others) != 3 {
		t.Errorf("no output of the amount: got %+v, %d others and %v; want ErrNoLock and 3 others", lock, len(others), err)
	}
	// A start above the lock's block does not find it; a start below 0
	// reads from block 0.
	b.node.asked = nil
	if lock, others, err = FindLock(ctx, b.node, types.Mainnet, b.terms, 7); !errors.Is(err, ErrNoLock) || len(others) != 0 {
		t.Errorf("a start at 7: got %+v, %+v and %v; want ErrNoLock", lock, others, err)
	}
	b.node.blocks = map[int64]string{0: paying(), 1: paying([]any{strings.Repeat("a4", 32), script, amount})}
	b.node.info.Blocks, b.node.info.Headers, b.node.asked, b.node.read = 1, 1, nil, nil
	b.node.prev = map[int64]string{1: types.Mainnet.GenesisHash}
	if lock, _, err = FindLock(ctx, b.node, types.Mainnet, b.terms, -40); err != nil || lock.Output.TxID != strings.Repeat("a4", 32) || fmt.Sprint(b.node.read) != "[0 1]" {
		t.Errorf("a negative start: got %+v and %v after blocks %v", lock, err, b.node.read)
	}
}

func sameFound(a, b Found) bool {
	return sameOutput(a.Output, b.Output) && a.Output.Height == b.Output.Height && a.Block == b.Block
}

func TestFindLockAnswersForOneChainAtOneTip(t *testing.T) {
	b := newBench(t)
	script, _ := b.p.OutputScript()
	b.node.info.Blocks, b.node.info.Headers, b.node.genesis = 8, 8, types.Mainnet.GenesisHash
	ctx := context.Background()
	find := func() (Found, []Found, error) {
		b.node.asked, b.node.infos = nil, 0
		b.node.blocks = map[int64]string{5: paying(), 6: paying([]any{strings.Repeat("a4", 32), script, int64(testFundedValue)}), 7: paying(), 8: paying()}
		return FindLock(ctx, b.node, types.Mainnet, b.terms, 5)
	}
	if lock, _, err := find(); err != nil || lock.Output.TxID != strings.Repeat("a4", 32) {
		t.Fatalf("one chain: got %+v and %v", lock, err)
	}
	b.node.prev = map[int64]string{7: "hash-of-another-6"}
	if lock, others, err := find(); !errors.Is(err, ErrTipMoved) || !sameFound(lock, Found{}) || others != nil {
		t.Errorf("block 7 does not name the block read at 6: got %+v, %+v and %v; want ErrTipMoved", lock, others, err)
	}
	b.node.prev = nil
	b.node.moved = map[int64]string{8: "hash-of-another-8"}
	if lock, others, err := find(); !errors.Is(err, ErrTipMoved) || !sameFound(lock, Found{}) || others != nil {
		t.Errorf("the last block read is no longer at its height: got %+v, %+v and %v; want ErrTipMoved", lock, others, err)
	}
	b.node.moved = nil

	// A tip that fell below a height of the read is a chain being
	// reorganised: for the last block asked for again, and for a block of
	// the range. With the tip still at the height the node's error stands.
	gone := fmt.Errorf("%w: Block height out of range", rpc.ErrPermanent)
	b.node.againErr = gone
	if _, _, err := find(); !errors.Is(err, gone) || errors.Is(err, ErrTipMoved) {
		t.Errorf("the node fails on the last height and its tip has not moved: got %v, want the node's error", err)
	}
	lower := b.node.info
	lower.Blocks, lower.Headers = 7, 7
	b.node.later = &lower
	if lock, others, err := find(); !errors.Is(err, ErrTipMoved) || !sameFound(lock, Found{}) || others != nil {
		t.Errorf("the tip fell below the last block read: got %+v, %+v and %v; want ErrTipMoved", lock, others, err)
	}
	b.node.againErr = nil
	b.node.asked, b.node.infos = nil, 0
	b.node.blocks = map[int64]string{5: paying(), 6: paying()}
	lower.Blocks, lower.Headers = 6, 6
	if _, _, err := FindLock(ctx, b.node, types.Mainnet, b.terms, 5); !errors.Is(err, ErrTipMoved) {
		t.Errorf("the tip fell below a block of the range: got %v, want ErrTipMoved", err)
	}
	b.node.later = nil

	// A party locks its own coin on the answer, so a node that is behind
	// and a node of another chain are refused before a block is read.
	b.node.read = nil
	b.node.info.Headers = 9
	if _, _, err := find(); !errors.Is(err, rpc.ErrNodeSyncing) || len(b.node.read) != 0 {
		t.Errorf("a node behind its headers: got %v after blocks %v, want rpc.ErrNodeSyncing and none", err, b.node.read)
	}
	b.node.info.Headers = 8
	b.node.info.Chain = "regtest"
	if _, _, err := find(); !errors.Is(err, rpc.ErrWrongChain) || len(b.node.read) != 0 {
		t.Errorf("a node of another chain: got %v after blocks %v, want rpc.ErrWrongChain and none", err, b.node.read)
	}
	b.node.info.Chain = types.Mainnet.ChainID
	// A node of another coin can report the same name; its genesis block
	// is another.
	b.node.genesis = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
	if _, _, err := find(); !errors.Is(err, rpc.ErrWrongChain) || len(b.node.read) != 0 {
		t.Errorf("a node with another genesis block: got %v after blocks %v, want rpc.ErrWrongChain and none", err, b.node.read)
	}
	b.node.genesis = types.Mainnet.GenesisHash

	// A value the node prints in a form that is not its own is no value.
	b.node.asked = nil
	b.node.blocks = map[int64]string{5: strings.Replace(paying([]any{strings.Repeat("a4", 32), script, int64(testFundedValue)}), `"value":5.00000000`, `"value":5e8`, 1), 6: paying(), 7: paying(), 8: paying()}
	if _, _, err := FindLock(ctx, b.node, types.Mainnet, b.terms, 5); err == nil || errors.Is(err, ErrNoLock) {
		t.Errorf("a value with an exponent: got %v, want an error that is not ErrNoLock", err)
	}
	// An output of the contract in a transaction the node names with no
	// identifier is no outpoint to audit.
	b.node.asked = nil
	b.node.blocks = map[int64]string{5: paying([]any{"", script, int64(testFundedValue)}), 6: paying(), 7: paying(), 8: paying()}
	if _, _, err := FindLock(ctx, b.node, types.Mainnet, b.terms, 5); !errors.Is(err, ErrOutpoint) {
		t.Errorf("a transaction with no identifier: got %v, want ErrOutpoint", err)
	}
	// Terms Audit refuses are refused before the node is asked.
	small := b.terms
	small.Amount = MinAmount - 1
	calls := b.node.calls
	if _, _, err := FindLock(ctx, b.node, types.Mainnet, small, 5); err == nil || b.node.calls != calls {
		t.Errorf("an amount below MinAmount: got %v after %d calls", err, b.node.calls-calls)
	}
}
