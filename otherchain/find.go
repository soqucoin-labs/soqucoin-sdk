package otherchain

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrNoLock reports a range of blocks in which no output pays the
	// contract with the amount or more.
	ErrNoLock = errors.New("otherchain: no block in the range holds an output of the contract with the amount")
)

// Found is an output that pays a contract, as a block holds it: the
// outpoint, its value in the chain's base unit, and the height and hash of
// its block. Raw is its transaction in hexadecimal as the node printed it in
// the same read, with witness data where it has any, and empty when the node
// printed none. The bytes are the node's and are not parsed: anyone can pay a
// script with a transaction of any form.
type Found struct {
	OutPoint OutPoint
	Value    int64
	Height   int64
	Block    string
	Raw      string
}

// printed is a transaction as a node prints it, in getblock at verbosity 2
// and in the verbose getrawtransaction. The node's own decoding is read, so
// a form of transaction ParseTx does not read is no way past the readers.
// Both forms carry the transaction's bytes as "hex" (Bitcoin Core v32.1
// src/rpc/blockchain.cpp line 276, Litecoin Core v0.21.5.8 line 198 with
// src/core_write.cpp line 280, Dogecoin Core v1.14.9
// src/rpc/rawtransaction.cpp line 235).
type printed struct {
	TxID string `json:"txid"`
	Hex  string `json:"hex"`
	Vin  []struct {
		TxID      string `json:"txid"`
		Vout      uint32 `json:"vout"`
		ScriptSig struct {
			Hex string `json:"hex"`
		} `json:"scriptSig"`
	} `json:"vin"`
	Vout []struct {
		Value        json.Number `json:"value"`
		ScriptPubKey struct {
			Hex string `json:"hex"`
		} `json:"scriptPubKey"`
	} `json:"vout"`
}

// transaction asks the node for the transaction id in its printed form
// (getrawtransaction, verbose) and refuses an answer that names another.
func transaction(ctx context.Context, n Node, id string) (*printed, error) {
	var t printed
	if err := call(ctx, n, &t, "getrawtransaction", id, true); err != nil {
		return nil, err
	}
	if !strings.EqualFold(t.TxID, id) {
		return nil, fmt.Errorf("otherchain: the node gave %q for the transaction %s", t.TxID, id)
	}
	return &t, nil
}

// readBlocks reads the node's blocks from height from to tip in order and
// passes each transaction to visit with its block's height and hash and its
// place in the block. A from below 1 reads from block 1. visit stops the read
// by returning true; readBlocks then returns nil and has not compared that
// block with the chain (atHeight does). Bitcoin Core and Litecoin Core print
// a block's transactions (getblock, verbosity 2). Dogecoin Core 1.14.9 prints
// their identifiers, so there each transaction is one more call
// (transaction), which needs -txindex.
//
// Each block must name the block read before it, and after a read to the end
// the last block must still be at its height; otherwise the chain was
// reorganised under the read (ErrTipMoved). A block that does not name the
// one before it is not visited, unless moved is true: its transactions are
// then visited before the refusal, for a visitor that takes from them what
// is true on any chain. A tip that fell below a height of the read is
// answered the same (hashAt).
func readBlocks(ctx context.Context, n Node, chain Chain, from int64, tip nodeTip, moved bool, visit func(height int64, hash string, place int, t *printed) (stop bool, err error)) error {
	var below string // the hash of the block read before this one
	for height := max(from, 1); height <= tip.height; height++ {
		hash, err := hashAt(ctx, n, height)
		if err != nil {
			return err
		}
		var block struct {
			Previous string            `json:"previousblockhash"`
			Tx       []json.RawMessage `json:"tx"`
		}
		verbosity := interface{}(2)
		if chain == Dogecoin {
			verbosity = true
		}
		if err := call(ctx, n, &block, "getblock", hash, verbosity); err != nil {
			return err
		}
		unlinked := below != "" && block.Previous != below
		if unlinked && !moved {
			return fmt.Errorf("%w: block %d does not name the block read at %d", ErrTipMoved, height, height-1)
		}
		below = hash
		for place, raw := range block.Tx {
			t := new(printed)
			if chain == Dogecoin {
				var id string
				err := json.Unmarshal(raw, &id)
				if err == nil {
					t, err = transaction(ctx, n, id)
				}
				if err != nil {
					return fmt.Errorf("otherchain: transaction %d of block %d: %w", place, height, err)
				}
			} else if err := json.Unmarshal(raw, t); err != nil {
				return fmt.Errorf("otherchain: transaction %d of block %d: %w", place, height, err)
			}
			if stop, err := visit(height, hash, place, t); err != nil || stop {
				return err
			}
		}
		if unlinked {
			return fmt.Errorf("%w: block %d does not name the block read at %d", ErrTipMoved, height, height-1)
		}
	}
	if below == "" {
		return nil
	}
	return atHeight(ctx, n, tip.height, below)
}

// atHeight refuses with ErrTipMoved when the node's block at height is no
// longer hash, or its tip is now below height (hashAt).
func atHeight(ctx context.Context, n Node, height int64, hash string) error {
	still, err := hashAt(ctx, n, height)
	if err != nil {
		return err
	}
	if still != hash {
		return fmt.Errorf("%w: block %d was replaced while the blocks were read", ErrTipMoved, height)
	}
	return nil
}

// hashAt returns the hash of the node's block at height, a height its tip had
// reached when the read began. When the node gives none and its tip is now
// below that height, the chain is being reorganised and the answer is
// ErrTipMoved; every other error is the node's.
func hashAt(ctx context.Context, n Node, height int64) (string, error) {
	var hash string
	err := call(ctx, n, &hash, "getblockhash", height)
	if err == nil {
		return hash, nil
	}
	var count int64
	if call(ctx, n, &count, "getblockcount") == nil && count < height {
		return "", fmt.Errorf("%w: the tip is at %d, below block %d of the read", ErrTipMoved, count, height)
	}
	return "", err
}

// FindLock reads the node's blocks from fromHeight to its tip for the
// outputs that pay want's pay-to-script-hash script, and returns the lock
// and the others. No outpoint is given: the script is derived from the
// contract, so nothing a counterparty sends or holds back after the terms
// can delay or mislead the read. A fromHeight below 1 reads from block 1.
//
// The lock is the first output, in the order of the chain, that pays the
// script, holds amount base units or more and is no output of a coinbase
// transaction, which Audit refuses: by the height of its block, the place of
// its transaction in the block, and its index. Every other output that pays
// the script is in others, in the same order. Anyone who knows the script
// can pay it, so an output of a lower value placed first is passed over.
// With no such output the answer is ErrNoLock, and others holds what pays
// the script.
//
// The answer says where an output is and what it holds. It does not say that
// the output is unspent or deep enough: Audit says that, and a party funds
// or claims on Audit's answer alone. The party that claims takes the lock
// and none of the others. The party that funded takes back the lock and each
// of the others with Refund. The height and the block hash are for the
// caller's record: a reorganisation that replaces the block changes the hash
// at that height.
//
// FindLock refuses a node of another chain or network than p and one that
// is not synchronised, as Audit does, and a chain reorganised under the read
// with ErrTipMoved. On Dogecoin the read is one call for each transaction of
// each block in the range and needs -txindex; a caller that has read to a
// height starts its next read there, less the blocks it allows a
// reorganisation.
func FindLock(ctx context.Context, n Node, p Params, want Contract, amount, fromHeight int64) (lock Found, others []Found, err error) {
	if want.LockUnit != Height {
		return Found{}, nil, ErrNotHeight
	}
	if amount <= 0 {
		return Found{}, nil, fmt.Errorf("otherchain: amount %d is not positive", amount)
	}
	script, err := want.OutputScript(p, P2SH)
	if err != nil {
		return Found{}, nil, err
	}
	tip, err := checkNode(ctx, n, p)
	if err != nil {
		return Found{}, nil, err
	}
	pays := hex.EncodeToString(script)
	found := false
	err = readBlocks(ctx, n, p.chain, fromHeight, tip, false, func(height int64, hash string, place int, t *printed) (bool, error) {
		for i, out := range t.Vout {
			if out.ScriptPubKey.Hex != pays {
				continue
			}
			value, err := baseUnits(out.Value)
			if err != nil {
				return false, err
			}
			if _, err := txidBytes(t.TxID); err != nil {
				return false, fmt.Errorf("otherchain: a transaction of block %d: %w", height, err)
			}
			f := Found{OutPoint: OutPoint{TxID: t.TxID, Index: uint32(i)}, Value: value, Height: height, Block: hash, Raw: t.Hex}
			if !found && place > 0 && value >= amount {
				lock, found = f, true
			} else {
				others = append(others, f)
			}
		}
		return false, nil
	})
	if err != nil {
		return Found{}, nil, err
	}
	if !found {
		return Found{}, others, fmt.Errorf("%w: %d base units or more, from height %d to %d; %d outputs pay the script and are not the lock",
			ErrNoLock, amount, max(fromHeight, 1), tip.height, len(others))
	}
	return lock, others, nil
}
