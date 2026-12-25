// Copyright (c) 2026 Soqucoin Labs Inc.
// Distributed under the MIT software license, see LICENSE.

package htlc

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/soqucoin-labs/soqucoin-sdk/rpc"
	"github.com/soqucoin-labs/soqucoin-sdk/types"
)

// ErrNoLock marks a range of blocks in which no output pays the contract's
// script with the amount or more.
var ErrNoLock = errors.New("htlc: no block in the range holds an output of the contract with the amount")

// Found is an output that pays a contract's script, as a block holds it.
type Found struct {
	// Output names the outpoint with its value in shors and the height of
	// the block that holds it.
	Output types.UTXO
	// Block is the hash of that block.
	Block string
}

// FindLock reads the node's blocks from fromHeight to its tip for the outputs
// that pay the script of terms.Params, and returns the lock and the others.
// No outpoint is given: the script is derived from the parameters, so nothing
// a counterparty sends or holds back after the terms can delay or mislead the
// read. A fromHeight below 0 reads from block 0.
//
// The lock is the first output, in the order of the chain, that pays the
// script and holds terms.Amount or more: by the height of its block, the
// place of its transaction in the block, and its index. Every other output
// that pays the script is in others, in the same order: one of a lower value
// before the lock, and each one after it. Anyone who knows the script can pay
// it, so an output of a lower value placed first is passed over. With no
// output of the amount the answer is ErrNoLock, and others holds what pays
// the script with less.
//
// The answer says where an output is and what it holds. It does not say that
// the output is unspent, deep enough or far enough from the lock height:
// Audit says that, and a party funds or claims on Audit's answer alone. The
// party that claims takes the lock and none of the others. The party that
// funded takes back the lock and each of the others with Refund. The height
// and the block hash are for the caller's record: a reorganisation that
// replaces the block changes the hash at that height.
//
// A node of another chain than network and one that is not synchronised are
// refused before a block is read (rpc.ErrWrongChain, rpc.ErrNodeSyncing). The
// chain is told by its name and by its genesis block, which must be
// network.GenesisHash: a node of another coin can report the same name. Each
// block read must name the block read before it, and the last one read must
// still be at its height when the answer is given; otherwise the chain was
// reorganised under the read and the answer is ErrTipMoved, which is
// transient. A tip that fell below a height of the read is answered the same.
func FindLock(ctx context.Context, node Node, network types.Network, terms Terms, fromHeight int64) (lock Found, others []Found, err error) {
	_, script, err := terms.check()
	if err != nil {
		return Found{}, nil, err
	}
	info, err := chain(ctx, node, network)
	if err != nil {
		return Found{}, nil, err
	}
	genesis, err := node.GetBlockHash(ctx, 0)
	if err != nil {
		return Found{}, nil, err
	}
	if genesis != network.GenesisHash {
		return Found{}, nil, fmt.Errorf("%w: the node's genesis block is %s, the network's is %q", rpc.ErrWrongChain, genesis, network.GenesisHash)
	}
	pays := hex.EncodeToString(script)
	found := false
	var below string // the hash of the block read before this one
	for height := max(fromHeight, 0); height <= info.Blocks; height++ {
		hash, err := hashAt(ctx, node, height)
		if err != nil {
			return Found{}, nil, err
		}
		raw, err := node.GetBlock(ctx, hash, 2)
		if err != nil {
			return Found{}, nil, err
		}
		var block struct {
			Previous string `json:"previousblockhash"`
			Tx       []struct {
				TxID string `json:"txid"`
				Vout []struct {
					Value        json.Number `json:"value"`
					ScriptPubKey struct {
						Hex string `json:"hex"`
					} `json:"scriptPubKey"`
				} `json:"vout"`
			} `json:"tx"`
		}
		if err := json.Unmarshal(raw, &block); err != nil {
			return Found{}, nil, fmt.Errorf("block %d: %w", height, err)
		}
		if below != "" && block.Previous != below {
			return Found{}, nil, fmt.Errorf("%w: block %d does not name the block read at %d", ErrTipMoved, height, height-1)
		}
		below = hash
		for _, t := range block.Tx {
			for i, out := range t.Vout {
				if out.ScriptPubKey.Hex != pays {
					continue
				}
				value, err := types.ParseSOQ(out.Value.String())
				if err != nil {
					return Found{}, nil, fmt.Errorf("the value of %s:%d: %w", t.TxID, i, err)
				}
				if err := outpointID(t.TxID); err != nil {
					return Found{}, nil, fmt.Errorf("a transaction of block %d: %w", height, err)
				}
				f := Found{Output: types.UTXO{TxID: t.TxID, Vout: uint32(i), Value: value, Height: height}, Block: hash}
				if !found && value >= terms.Amount {
					lock, found = f, true
				} else {
					others = append(others, f)
				}
			}
		}
	}
	if below != "" {
		tip, err := hashAt(ctx, node, info.Blocks)
		if err != nil {
			return Found{}, nil, err
		}
		if tip != below {
			return Found{}, nil, fmt.Errorf("%w: block %d was replaced while the blocks were read", ErrTipMoved, info.Blocks)
		}
	}
	if !found {
		return Found{}, others, fmt.Errorf("%w: %d shors or more, from height %d to %d; %d outputs pay the script with less",
			ErrNoLock, terms.Amount, max(fromHeight, 0), info.Blocks, len(others))
	}
	return lock, others, nil
}

// hashAt returns the hash of the node's block at height, a height its tip had
// reached when the read began. When the node gives none and its tip is now
// below that height, the chain is being reorganised and the answer is
// ErrTipMoved; every other error is the node's.
func hashAt(ctx context.Context, node Node, height int64) (string, error) {
	hash, err := node.GetBlockHash(ctx, height)
	if err == nil {
		return hash, nil
	}
	if info, infoErr := node.GetBlockchainInfo(ctx); infoErr == nil && info.Blocks < height {
		return "", fmt.Errorf("%w: the tip is at %d, below block %d of the read", ErrTipMoved, info.Blocks, height)
	}
	return "", err
}
