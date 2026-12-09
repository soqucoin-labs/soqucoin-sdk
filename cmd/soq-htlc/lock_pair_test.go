// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/soqucoin-labs/soqucoin-sdk/htlc"
	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
)

// lockAt moves the bench's contract to a lock height left blocks above the
// tip, with the funded output paying to the new script at depth
// confirmations.
func (b *bench) lockAt(left, depth int64) {
	b.t.Helper()
	b.p.LockHeight = htlc.Height(benchTip + left)
	script, err := b.p.OutputScript()
	if err != nil {
		b.t.Fatal(err)
	}
	out := b.node.outs[contract]
	out.ScriptPubKey.Hex, out.Confirmations = hex.EncodeToString(script), depth
}

// fundAs runs fund with the bench's terms and the role flags given.
func (b *bench) fundAs(role ...string) error {
	return b.run(args([]string{"fund"}, b.contract(), b.as(b.payer),
		[]string{"-amount", "1", "-line-30-shors", benchLine30, "-inputs", coin, "-record", filepath.Join(b.dir, "fund.json")}, role)...)
}

// litecoin names the initiator's lock on Litecoin, left blocks above a tip.
func litecoin(left int64) []string {
	return []string{"-initiator-chain", "litecoin", "-initiator-lock-height", fmt.Sprint(5_000 + left), "-initiator-tip", "5000"}
}

// fund states the caller's role. With neither -first nor the initiator's
// lock, with both, with part of the lock, or with a chain the swap cannot
// pair, it refuses before anything is opened, and prints no value.
func TestFundRequiresTheCallersRole(t *testing.T) {
	secret := strings.Repeat("5e", 32)
	for name, c := range map[string]struct {
		role []string
		want error
		flag string
	}{
		"neither":         {nil, htlc.ErrRole, "-first"},
		"both":            {append([]string{"-first"}, litecoin(200)...), htlc.ErrRole, "-first"},
		"no tip":          {[]string{"-initiator-chain", "litecoin", "-initiator-lock-height", "5200"}, nil, "-initiator-tip"},
		"inclusion alone": {[]string{"-initiator-inclusion", "8"}, nil, "-initiator-chain"},
		"soqucoin":        {[]string{"-initiator-chain", "soqucoin", "-initiator-lock-height", "5200", "-initiator-tip", "5000"}, nil, "-initiator-chain"},
		"a secret":        {[]string{"-initiator-chain", secret, "-initiator-lock-height", "5200", "-initiator-tip", "5000"}, nil, "-initiator-chain"},
	} {
		b := newBench(t)
		err := b.fundAs(c.role...)
		if err == nil || (c.want != nil && !errors.Is(err, c.want)) || !strings.Contains(err.Error(), c.flag) || strings.Contains(err.Error(), secret) {
			t.Errorf("%s: got %v, want a refusal naming %s and no value", name, err, c.flag)
		}
		if _, statErr := os.Stat(filepath.Join(b.dir, "fund.json")); len(b.dialed) != 0 || statErr == nil {
			t.Errorf("%s: the node was dialled (%v) or the record written", name, b.dialed)
		}
	}
}

// A second funder's lock on SOQ has to end early enough before the
// initiator's on Litecoin. The bench's SOQ lock is 36 blocks ahead: the
// initiator's side needs (36 + 10) * 60 * 1.5 + 3,600 = 7,740 seconds, and a
// Litecoin lock x blocks ahead gives (x - 12 - 6) * 150 / 1.25, so 83 blocks
// pass and 82 do not. A SOQ lock 600 blocks ahead against a Litecoin lock of
// 200 blocks, the later lock in the participant's hands, is refused before
// anything is signed or sent.
func TestFundSecondChecksTheInitiatorsLock(t *testing.T) {
	b := newBench(t)
	if err := b.fundAs(litecoin(82)...); !errors.Is(err, lockpair.ErrPair) || len(b.node.sent) != 0 {
		t.Errorf("Litecoin 82 blocks: got %v with %d sent, want lockpair.ErrPair and nothing sent", err, len(b.node.sent))
	}
	if _, err := os.Stat(filepath.Join(b.dir, "fund.json")); err == nil {
		t.Error("a record was written for a refused funding")
	}
	if err := b.fundAs(litecoin(83)...); err != nil || len(b.node.sent) != 1 {
		t.Errorf("Litecoin 83 blocks: got %v with %d sent, want the funding sent", err, len(b.node.sent))
	}

	b = newBench(t)
	b.lockAt(600, 30)
	if err := b.fundAs(litecoin(200)...); !errors.Is(err, lockpair.ErrPair) || len(b.node.sent) != 0 {
		t.Errorf("SOQ 600 blocks against Litecoin 200: got %v with %d sent, want lockpair.ErrPair", err, len(b.node.sent))
	}
	// A wider inclusion on the initiator's chain asks for more: 84 blocks
	// with an inclusion of 7.
	b = newBench(t)
	if err := b.fundAs(append(litecoin(83), "-initiator-inclusion", "7")...); !errors.Is(err, lockpair.ErrPair) {
		t.Errorf("Litecoin 83 blocks, inclusion 7: got %v, want lockpair.ErrPair", err)
	}
}

// audit checks the lock the payee will fund on the other chain against the
// audited one. The initiator's SOQ lock leaves 400 blocks at the 288 tier and
// the payee names a Litecoin lock 200 blocks ahead, about 500 minutes: the
// audit passed before; it is refused now. At 30 confirmations the SOQ side
// gives (left - 30 - 30) * 40 seconds against Litecoin's 49,950, so 1,309
// blocks pass and 1,308 do not.
func TestAuditChecksTheParticipantsLock(t *testing.T) {
	participant := []string{"-participant-chain", "litecoin", "-participant-lock-height", "5200", "-participant-tip", "5000"}
	audit := func(b *bench, terms []string, more ...string) error {
		return b.run(args([]string{"audit", "-blocks-to-lock", "1"}, b.contract(), b.as(b.payee), []string{"-amount", "1", "-outpoint", contract}, terms, more)...)
	}
	b := newBench(t)
	b.lockAt(400, 288)
	if err := audit(b, nil); err != nil {
		t.Fatalf("the audit alone: %v", err)
	}
	if err := audit(b, nil, participant...); !errors.Is(err, lockpair.ErrPair) {
		t.Errorf("SOQ 400 blocks at 288 against Litecoin 200: got %v, want lockpair.ErrPair", err)
	}

	line30 := []string{"-line-30-shors", benchLine30}
	b = newBench(t)
	b.lockAt(1_308, 30)
	if err := audit(b, line30, participant...); !errors.Is(err, lockpair.ErrPair) {
		t.Errorf("SOQ 1,308 blocks: got %v, want lockpair.ErrPair", err)
	}
	b.lockAt(1_309, 30)
	if err := audit(b, line30, participant...); err != nil {
		t.Errorf("SOQ 1,309 blocks: got %v, want a pass", err)
	}
	if want := "a litecoin lock at height 5200, with that chain's tip at 5000, ends early enough before this one\n"; !strings.HasSuffix(b.stdout.String(), want) {
		t.Errorf("printed %q, want it to end %q", b.stdout.String(), want)
	}
	if err := audit(b, line30, participant[:4]...); err == nil || !strings.Contains(err.Error(), "-participant-tip") || len(b.dialed) != 2 {
		t.Errorf("no participant's tip: got %v after %d dials, want a refusal naming -participant-tip before the node is dialled", err, len(b.dialed))
	}
}

// A funding the second check of htlc.Fund held back was not sent, and its
// recorded bytes are never sent: the text says so, and does not tell the
// caller to send them again.
func TestARefusedPairAfterTheRecordSaysNothingWasSent(t *testing.T) {
	err := recorded(fmt.Errorf("%w, at the second check after the record; nothing was sent", lockpair.ErrPair), &tx.Transaction{Version: 2}, "fund.json")
	if !errors.Is(err, lockpair.ErrPair) || !strings.Contains(err.Error(), "do not send those bytes") || strings.Contains(err.Error(), "send those bytes again") {
		t.Errorf("got %q", err)
	}
}
