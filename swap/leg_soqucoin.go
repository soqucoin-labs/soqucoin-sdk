// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package swap

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/soqucoin-labs/soqucoin-sdk/htlc"
	"github.com/soqucoin-labs/soqucoin-sdk/lockpair"
	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
	"github.com/soqucoin-labs/soqucoin-sdk/tx"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// SoqucoinNode is what the leg of Soqucoin asks of the party's own node.
// *rpc.Client is one. Call reads the mempool and a transaction's bytes.
type SoqucoinNode interface {
	htlc.Node
	Call(ctx context.Context, method string, params ...interface{}) (json.RawMessage, error)
}

// Soqucoin holds the settings of the leg of Soqucoin, which lies over package
// htlc. Party is the network, the signer and the payment address of the
// party's own key: fundings pay their change to it, and claims and refunds
// pay it. Line30 and Line120 are the party's value lines (htlc.Terms). The
// leg audits an amount at htlc.MinDepth of it under those lines, and the
// Chain it is run in takes that depth or more. Inputs returns payment outputs
// of Party.Address to fund from, and a leg with none funds nothing. Limit is
// the time of one call, DefaultLimit at zero. The leg sets no fee rate: every
// transaction pays what package htlc reads from the node.
type Soqucoin struct {
	Node            SoqucoinNode
	Party           htlc.Party
	Line30, Line120 int64
	Inputs          func(ctx context.Context) ([]types.UTXO, error)
	Limit           time.Duration
}

// Leg returns the leg. It ends every call in its own time (Leg), and refuses
// settings with no node, no signer, no address or a negative limit.
func (s Soqucoin) Leg() (Leg, error) {
	if s.Node == nil || s.Party.Signer == nil || s.Party.Address == "" || s.Limit < 0 {
		return nil, fmt.Errorf("%w: the leg of Soqucoin wants a node, a signer, an address and no negative limit", ErrSettings)
	}
	if s.Limit == 0 {
		s.Limit = DefaultLimit
	}
	return timed{leg: &soqucoin{s}, limit: s.Limit}, nil
}

// mempoolRead is the most entries of a mempool that Fund reads for a funding
// that waits. With more it refuses: it cannot say that none pays the script.
const mempoolRead = 5_000

// soqucoin is the leg. Every check of a contract is package htlc's.
type soqucoin struct{ Soqucoin }

// sender is the node as a method that sends uses it. It notes that a
// broadcast was asked, so the leg can say when nothing of a transaction left
// the process: none was asked, or the time of the call was over before one.
type sender struct {
	SoqucoinNode
	asked bool
}

func (n *sender) Broadcast(ctx context.Context, rawTxHex, txid string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	n.asked = true
	return n.SoqucoinNode.Broadcast(ctx, rawTxHex, txid)
}

// unsent marks an error of a call that asked no broadcast of the node.
func (n *sender) unsent(err error) error {
	if err != nil && !n.asked {
		return nothingSent(err)
	}
	return err
}

// nothingSent marks an error of a method that sends, where it stands before
// any broadcast was asked of the node.
func nothingSent(err error) error { return fmt.Errorf("%w: %w", ErrUnsent, err) }

// terms returns the contract as package htlc reads it. A lock of another
// chain or network than the leg's is refused, and so is a lock height or a
// key hash that package htlc's types would read as another value.
func (l *soqucoin) terms(c Contract) (htlc.Terms, error) {
	lock := c.Terms.Initiator
	if c.Lock == LockR {
		lock = c.Terms.Responder
	}
	if (c.Lock != LockI && c.Lock != LockR) || lock.Chain != lockpair.Soqucoin || lock.Network != l.Party.Network.GenesisHash {
		return htlc.Terms{}, fmt.Errorf("%w: %v is not a lock of Soqucoin on %s", ErrOtherChain, c, l.Party.Network.Name)
	}
	if lock.LockHeight < 1 || lock.LockHeight > int64(htlc.MaxLockHeight) || len(lock.ClaimKeyHash) != 32 || len(lock.RefundKeyHash) != 32 {
		return htlc.Terms{}, fmt.Errorf("%w: %v has no lock height or key hashes of Soqucoin", ErrLeg, c)
	}
	return htlc.Terms{
		Params: htlc.Params{Hash: c.Terms.Hash, PayeeKeyHash: [32]byte(lock.ClaimKeyHash), PayerKeyHash: [32]byte(lock.RefundKeyHash),
			LockHeight: htlc.Height(lock.LockHeight)},
		Amount: lock.Amount, Line30: l.Line30, Line120: l.Line120,
	}, nil
}

// synced reads the node's tip. It refuses a node of another chain or network,
// told by the chain's name and by its genesis block, and one that is in
// initial block download or behind its headers.
func (l *soqucoin) synced(ctx context.Context) (*rpc.BlockchainInfo, error) {
	info, err := l.Node.GetBlockchainInfo(ctx)
	if err != nil {
		return nil, err
	}
	genesis, err := l.Node.GetBlockHash(ctx, 0)
	if err != nil {
		return nil, err
	}
	if network := l.Party.Network; info.Chain != network.ChainID || genesis != network.GenesisHash {
		return nil, fmt.Errorf("%w: the node reports %q with the genesis block %s", ErrOtherChain, info.Chain, genesis)
	}
	if info.InitialSync || info.Headers > info.Blocks {
		return nil, fmt.Errorf("%w (blocks %d, headers %d)", rpc.ErrNodeSyncing, info.Blocks, info.Headers)
	}
	return info, nil
}

func (l *soqucoin) Tip(ctx context.Context, of Side) (Tip, error) {
	if of.Chain != lockpair.Soqucoin || of.Network != l.Party.Network.GenesisHash {
		return Tip{}, fmt.Errorf("%w: the tip asked for is of %s", ErrOtherChain, of.Chain)
	}
	info, err := l.synced(ctx)
	if err != nil {
		return Tip{}, err
	}
	return Tip{Height: info.Blocks, Hash: info.BestBlockHash}, nil
}

func (l *soqucoin) KeyHash(context.Context) ([]byte, error) {
	key, err := l.Party.Signer.PublicKeyFor(l.Party.Address)
	if err != nil {
		return nil, err
	}
	hash, err := htlc.KeyHash(key)
	return hash[:], err
}

// raw returns the bytes of a transaction as the node serves them, in hex, and
// none for one it serves no more: one whose outputs are all spent, on a node
// without a transaction index, and one that left the mempool. The bytes are
// not parsed: anyone can pay a script with a transaction of any form.
func (l *soqucoin) raw(ctx context.Context, txid string) (string, error) {
	reply, err := l.Node.Call(ctx, "getrawtransaction", txid)
	if refusal := (*rpc.Error)(nil); errors.As(err, &refusal) && refusal.Code == rpc.CodeInvalidAddressOrKey {
		return "", nil
	} else if err != nil {
		return "", err
	}
	var raw string
	if err := json.Unmarshal(reply, &raw); err != nil {
		return "", fmt.Errorf("the bytes of %s: %w", txid, err)
	}
	return raw, nil
}

// own returns a transaction of the party's own making as the node serves it,
// held to its identifier, and nil for one the node serves no more.
func (l *soqucoin) own(ctx context.Context, txid string) (*tx.Transaction, error) {
	raw, err := l.raw(ctx, txid)
	if err != nil || raw == "" {
		return nil, err
	}
	t, err := tx.DeserializeHex(raw)
	if err != nil || t.TxID() != txid {
		return nil, errors.Join(err, fmt.Errorf("%w: the node's bytes for %s are not that transaction", ErrLeg, txid))
	}
	return t, nil
}

// Find is htlc.FindLock: the lock, then every later output of the script with
// the amount or more. ErrNoLock is the answer of a complete read of a
// synchronised node, which FindLock holds. Raw is empty for an output whose
// transaction the node serves no more.
func (l *soqucoin) Find(ctx context.Context, c Contract, from int64) ([]Found, error) {
	terms, err := l.terms(c)
	if err != nil {
		return nil, err
	}
	lock, others, err := htlc.FindLock(ctx, l.Node, l.Party.Network, terms, from)
	if errors.Is(err, htlc.ErrNoLock) {
		return nil, fmt.Errorf("%w: %w", ErrNoLock, err)
	} else if err != nil {
		return nil, err
	}
	var found []Found
	for _, f := range append([]htlc.Found{lock}, others...) {
		if f.Output.Value < terms.Amount {
			continue
		}
		raw, err := l.raw(ctx, f.Output.TxID)
		if err != nil {
			return nil, err
		}
		found = append(found, Found{TxID: f.Output.TxID, Index: f.Output.Vout, Value: f.Output.Value, Height: f.Output.Height, Block: f.Block, Raw: raw})
	}
	return found, nil
}

func (l *soqucoin) Holds(ctx context.Context, txid string, index uint32) (bool, error) {
	out, err := l.Node.GetTxOut(ctx, txid, index, true)
	return out != nil, err
}

func (l *soqucoin) Audit(ctx context.Context, c Contract, at Found, toLock int64) error {
	terms, err := l.terms(c)
	if err != nil {
		return err
	}
	_, err = htlc.Audit(ctx, l.Node, l.Party, terms, at.TxID, at.Index, toLock)
	return err
}

// pooled refuses while an entry of the node's mempool holds the script's
// bytes: a record put back to before its funding holds no outpoint to ask
// for, and the read of the blocks sees no funding that waits. An entry the
// node no longer gives may be in a block by now, so it is an error too.
func (l *soqucoin) pooled(ctx context.Context, script []byte) error {
	reply, err := l.Node.Call(ctx, "getrawmempool")
	if err != nil {
		return err
	}
	var ids []string
	if err := json.Unmarshal(reply, &ids); err != nil {
		return fmt.Errorf("the node's mempool: %w", err)
	}
	if len(ids) > mempoolRead {
		return fmt.Errorf("%w: the mempool holds %d entries and %d are read", ErrFundingWaits, len(ids), mempoolRead)
	}
	for _, id := range ids {
		raw, err := l.raw(ctx, id)
		if err != nil {
			return fmt.Errorf("the mempool entry %s: %w", id, err)
		}
		if raw == "" {
			return fmt.Errorf("the mempool entry %s is served no more", id)
		}
		if strings.Contains(strings.ToLower(raw), hex.EncodeToString(script)) {
			return fmt.Errorf("%w: %s", ErrFundingWaits, id)
		}
	}
	return nil
}

// unmoved holds the node's tip to read, the tip the machine searched the
// blocks at (htlc.ErrTipMoved). It is asked for after the mempool was read: a
// funding that waited at the search, and is in a block by the time of that
// read, is in neither, and the tip tells of every such block. A node whose
// chain grows, or gives way to one with more work, does not return to a tip
// it left, so one hash at both ends is one chain between them. A tip with no
// hash names no block and holds nothing.
func (l *soqucoin) unmoved(ctx context.Context, read Tip) error {
	info, err := l.Node.GetBlockchainInfo(ctx)
	if err != nil {
		return err
	}
	if read.Hash == "" || info.BestBlockHash != read.Hash {
		return fmt.Errorf("%w: the blocks were searched at %q and the node's tip is %q", htlc.ErrTipMoved, read.Hash, info.BestBlockHash)
	}
	return nil
}

// Fund is htlc.Fund from the outputs Inputs returns, with the change to the
// party's address. The lock margin is the depth and one block, as package
// otherchain holds its fundings to: an audit at the depth needs a block left
// before the lock height. Nothing is signed while a transaction that pays
// the script waits at the node (ErrFundingWaits), nor unless the node still
// stands at read, the tip the machine searched the blocks at, once the
// mempool was read (htlc.ErrTipMoved). A block that comes after that is of no
// account here: the blocks and the mempool were read on one chain.
func (l *soqucoin) Fund(ctx context.Context, c Contract, pair *lockpair.Lock, read Tip, note Note) error {
	terms, err := l.terms(c)
	if err != nil {
		return nothingSent(err)
	}
	if l.Inputs == nil {
		return nothingSent(fmt.Errorf("%w: the leg of Soqucoin was given no inputs to fund from", ErrSettings))
	}
	script, err := terms.Params.OutputScript()
	if err != nil {
		return nothingSent(err)
	}
	if err := l.pooled(ctx, script); err != nil {
		return nothingSent(err)
	}
	if err := l.unmoved(ctx, read); err != nil {
		return nothingSent(err)
	}
	inputs, err := l.Inputs(ctx)
	if err != nil {
		return nothingSent(err)
	}
	f := htlc.Funding{Inputs: inputs, ChangeAddress: l.Party.Address, First: c.Lock == LockI, Initiator: pair,
		LockMargin: htlc.MinDepth(terms.Amount, l.Line30, l.Line120) + 1}
	node := &sender{SoqucoinNode: l.Node}
	_, _, err = htlc.Fund(ctx, node, l.Party, terms, f, record(note))
	return node.unsent(err)
}

// Send hands bytes to the node, which answers no error for a transaction its
// mempool holds or a block of its chain holds with an output unspent.
func (l *soqucoin) Send(ctx context.Context, rawHex string) error {
	t, err := tx.DeserializeHex(rawHex)
	if err != nil {
		return nothingSent(err)
	}
	node := &sender{SoqucoinNode: l.Node}
	_, err = node.Broadcast(ctx, rawHex, t.TxID())
	return node.unsent(err)
}

// spend is the destination of a claim and of a refund: the party's address.
func (l *soqucoin) spend() htlc.Spend { return htlc.Spend{PayToAddress: l.Party.Address} }

// record hands a transaction to a note under index 0: the contract is output
// 0 of a funding of package htlc (BuildFunding), and a spend has no index.
func record(note Note) htlc.Record {
	return func(txid, raw string) error { return note(txid, 0, raw) }
}

func (l *soqucoin) Claim(ctx context.Context, c Contract, at Found, secret [32]byte, inclusion int64, note Note) error {
	terms, err := l.terms(c)
	if err != nil {
		return nothingSent(err)
	}
	node := &sender{SoqucoinNode: l.Node}
	_, err = htlc.Claim(ctx, node, l.Party, terms, at.TxID, at.Index, secret, l.spend(), inclusion, record(note))
	return node.unsent(err)
}

func (l *soqucoin) ClaimPublic(ctx context.Context, c Contract, at Found, secret [32]byte, note Note) error {
	terms, err := l.terms(c)
	if err != nil {
		return nothingSent(err)
	}
	node := &sender{SoqucoinNode: l.Node}
	_, err = htlc.ClaimPublicSecret(ctx, node, l.Party, terms, at.TxID, at.Index, secret, l.spend(), record(note))
	return node.unsent(err)
}

// Raise is htlc.Raise of the claim of the output, at the rate package htlc
// reads from the node. On Soqucoin a raise is a child of the claim that takes
// the place of the child before, so the claim is what is raised whichever of
// the two waiting names. A waiting that the node does not serve, or that is
// neither the output's one spend with no lock time, which is its claim, nor
// spends that claim with its first input, is refused, a refund among them.
func (l *soqucoin) Raise(ctx context.Context, c Contract, at Found, waiting string, note Note) error {
	terms, err := l.terms(c)
	if err != nil {
		return nothingSent(err)
	}
	claims := func(t *tx.Transaction) bool {
		return t != nil && t.LockTime == 0 && len(t.Inputs) == 1 && prevID(t.Inputs[0]) == at.TxID && t.Inputs[0].Vout == at.Index
	}
	claim, err := l.own(ctx, waiting)
	if err == nil && claim != nil && !claims(claim) && len(claim.Inputs) > 0 {
		claim, err = l.own(ctx, prevID(claim.Inputs[0]))
	}
	if err == nil && !claims(claim) {
		err = fmt.Errorf("%w: %s is no claim of %s:%d and no child of one", htlc.ErrNotWaiting, waiting, at.TxID, at.Index)
	}
	if err != nil {
		return nothingSent(err)
	}
	node := &sender{SoqucoinNode: l.Node}
	_, err = htlc.Raise(ctx, node, l.Party, terms, claim, htlc.Raising{}, record(note))
	return node.unsent(err)
}

// Refund is htlc.Refund, and htlc.RefundAgain once a refund was sent before.
// last is refused when it spends another output than at.
func (l *soqucoin) Refund(ctx context.Context, c Contract, at Found, last string, note Note) error {
	terms, err := l.terms(c)
	if err != nil {
		return nothingSent(err)
	}
	node := &sender{SoqucoinNode: l.Node}
	if last == "" {
		_, err = htlc.Refund(ctx, node, l.Party, terms.Params, at.TxID, at.Index, l.spend(), record(note))
		return node.unsent(err)
	}
	before, err := tx.DeserializeHex(last)
	if err != nil {
		return node.unsent(err)
	}
	if len(before.Inputs) != 1 || prevID(before.Inputs[0]) != at.TxID || before.Inputs[0].Vout != at.Index {
		return node.unsent(fmt.Errorf("%w: the refund sent before is of another output than %s:%d", ErrLeg, at.TxID, at.Index))
	}
	_, _, err = htlc.RefundAgain(ctx, node, l.Party, terms.Params, before, l.spend(), record(note))
	return node.unsent(err)
}

// prevID returns the identifier of the transaction an input spends, as a node
// prints it.
func prevID(in tx.TxInput) string {
	id := in.TxID
	slices.Reverse(id[:])
	return hex.EncodeToString(id[:])
}

// Spend reads the spend of an output: in the node's blocks, and in its mempool
// while no block spends it. A secret is taken by its hash alone and returned
// from any node. Every other answer is given only by a synchronised node of
// the leg's network: the block of a spend while the node still holds that
// block at that height, a spend that shows no secret, and ErrNoSpend at the
// tip the output was read at. A spend that shows the secret is read as a
// claim: the branch it took is not told here. A spend the node prints with no
// witness is an error, htlc.ErrNoWitness, and no refund: it may be a claim.
func (l *soqucoin) Spend(ctx context.Context, c Contract, at Found) (Spent, error) {
	terms, err := l.terms(c)
	if err != nil {
		return Spent{}, err
	}
	out, err := l.Node.GetTxOut(ctx, at.TxID, at.Index, false)
	if err != nil {
		return Spent{}, err
	}
	if out != nil { // no block spends it
		secret, txid, err := htlc.WaitingSecret(ctx, l.Node, terms.Params, at.TxID, at.Index)
		if err == nil {
			return Spent{TxID: txid, Secret: &secret}, nil
		}
		if !errors.Is(err, htlc.ErrNoSecret) && !errors.Is(err, htlc.ErrNoSpend) {
			return Spent{}, err
		}
		info, syncErr := l.synced(ctx)
		switch {
		case syncErr != nil:
			return Spent{}, syncErr
		case errors.Is(err, htlc.ErrNoSecret):
			return Spent{TxID: txid}, nil
		case info.BestBlockHash != out.BestBlock:
			return Spent{}, fmt.Errorf("%w: the output was read at another tip than the node's", htlc.ErrTipMoved)
		}
		return Spent{}, fmt.Errorf("%w: %w", ErrNoSpend, err)
	}
	s, err := htlc.FindSpend(ctx, l.Node, terms.Params, at.TxID, at.Index, at.Height)
	shown := err == nil
	if !shown && !errors.Is(err, htlc.ErrNoSecret) {
		return Spent{}, err
	}
	spent := Spent{TxID: s.TxID}
	if shown {
		spent.Secret = &s.Secret
	}
	if _, err = l.synced(ctx); err == nil {
		var hash string
		if hash, err = l.Node.GetBlockHash(ctx, s.Height); err == nil && hash != s.Block {
			err = fmt.Errorf("%w: block %d is no longer the one that held the spend", htlc.ErrTipMoved, s.Height)
		}
	}
	switch {
	case err == nil:
		spent.Height, spent.Block = s.Height, s.Block
	case !shown:
		return Spent{}, err
	}
	return spent, nil
}
