package otherchain

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/ripemd160" //nolint:gosec,staticcheck // HASH160, used below, is the chains' own rule
)

// OutputForm is the kind of output that pays to a contract. The zero value is
// not a form.
type OutputForm int

const (
	// P2SH is pay-to-script-hash: the output holds the HASH160 of the
	// contract and the spend carries the contract in its scriptSig.
	P2SH OutputForm = iota + 1
	// P2WSH is pay-to-witness-script-hash, version 0: the output holds the
	// SHA-256 of the contract and the spend carries the contract in its
	// witness. Dogecoin has no such output.
	P2WSH
)

// Chain names one of the chains the package builds for.
type Chain string

const (
	Bitcoin  Chain = "bitcoin"
	Litecoin Chain = "litecoin"
	Dogecoin Chain = "dogecoin"
)

// Network names a network of a chain.
type Network string

const (
	Mainnet Network = "mainnet"
	Testnet Network = "testnet"
	Regtest Network = "regtest"
)

// Params are the address parameters of one network of one chain. They come
// from ParamsFor; the zero value is refused. Bitcoin's Testnet parameters
// accept a signet node, since every signet shares one genesis hash.
type Params struct {
	chain         Chain
	network       Network
	scriptVersion byte   // version byte of a pay-to-script-hash address
	witnessHRP    string // prefix of a witness address; empty where the chain has no SegWit
}

// The script-hash version byte and the witness prefix of each network, from
// each chain's node source.
//
// Bitcoin Core v32.1, src/kernel/chainparams.cpp: lines 177 and 182 (main),
// 297 and 302 (testnet), 673 and 678 (regtest). Its testnet4 and signet share
// testnet's two values (lines 410, 415, 565 and 570).
//
// Litecoin Core v0.21.5.8, src/chainparams.cpp: lines 147 and 152 (main), 259
// and 264 (testnet), 373 and 378 (regtest). The version byte is the second
// script prefix, the one its encoder writes (src/key_io.cpp line 37).
//
// Dogecoin Core v1.14.9, src/chainparams.cpp: lines 168 (main), 328 (testnet)
// and 473 (regtest). It has no witness prefix.
var networks = map[Chain]map[Network]Params{
	Bitcoin: {
		Mainnet: {Bitcoin, Mainnet, 5, "bc"},
		Testnet: {Bitcoin, Testnet, 196, "tb"},
		Regtest: {Bitcoin, Regtest, 196, "bcrt"},
	},
	Litecoin: {
		Mainnet: {Litecoin, Mainnet, 50, "ltc"},
		Testnet: {Litecoin, Testnet, 58, "tltc"},
		Regtest: {Litecoin, Regtest, 58, "rltc"},
	},
	Dogecoin: {
		Mainnet: {Dogecoin, Mainnet, 22, ""},
		Testnet: {Dogecoin, Testnet, 196, ""},
		Regtest: {Dogecoin, Regtest, 196, ""},
	},
}

// nodeChain is what a node of one network says about its chain: the name
// getblockchaininfo gives in "chain", and the hash of its genesis block,
// which getblockhash 0 gives.
type nodeChain struct {
	name, genesis string
}

// The nodes each Params accepts. A pay-to-script-hash output script is the
// same bytes on every chain and network, so only these tell a node of
// another chain or network apart.
//
// Bitcoin Core v32.1: the names in src/util/chaintype.cpp lines 16 to 24;
// the genesis hashes in src/kernel/chainparams.cpp lines 160 (main), 285
// (testnet3), 400 (testnet4), 540 (signet; every signet shares it) and 633
// (regtest).
//
// Litecoin Core v0.21.5.8: the names in src/chainparamsbase.cpp lines 14 to
// 17; the genesis hashes in src/chainparams.cpp lines 131 (main), 247
// (testnet4, named "test") and 348 (regtest). Its -signet runs the testnet
// parameters (line 457), so it answers as testnet.
//
// Dogecoin Core v1.14.9, src/chainparams.cpp: the names at lines 76, 230
// and 383; the genesis hashes at lines 160 (main), 320 (testnet) and 450
// (regtest).
var nodeChains = map[Chain]map[Network][]nodeChain{
	Bitcoin: {
		Mainnet: {{"main", "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"}},
		Testnet: {
			{"test", "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943"},
			{"testnet4", "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043"},
			{"signet", "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6"},
		},
		Regtest: {{"regtest", "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"}},
	},
	Litecoin: {
		Mainnet: {{"main", "12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2"}},
		Testnet: {{"test", "4966625a4b2851d9fdee139e56211a0d88575f59ed816ff5e6a63deb4e3e29a0"}},
		Regtest: {{"regtest", "530827f38f93b43ed12af0b3ad25a288dc02ed74d6d7857862df51fc56c416f9"}},
	},
	Dogecoin: {
		Mainnet: {{"main", "1a91e3dace36e2be3bf030a65679fe821aa1d6ef92e7c9902eb318182c355691"}},
		Testnet: {{"test", "bb0a78264637406b6360aad926284d544d7049f45189db5664f3c4d07350559e"}},
		Regtest: {{"regtest", "3d2160a3b5dc4a9d62e7e66a295f70313ac808440ef7400d6c0772171ce973a5"}},
	},
}

// GenesisHashes returns the genesis block hashes of the nodes these
// parameters accept, in lowercase hex: one for every network but Bitcoin's
// Testnet, which holds testnet3, testnet4 and signet.
func (p Params) GenesisHashes() []string {
	var out []string
	for _, n := range nodeChains[p.chain][p.network] {
		out = append(out, n.genesis)
	}
	return out
}

// ParamsFor returns the parameters of a network of a chain.
func ParamsFor(chain Chain, network Network) (Params, error) {
	p, ok := networks[chain][network]
	if !ok {
		return Params{}, fmt.Errorf("otherchain: no parameters for chain %q, network %q", chain, network)
	}
	return p, nil
}

// OutputScript returns the script of the output that pays to the contract in
// the given form on the chain of p. It refuses the witness form on a chain
// that has no SegWit, where such an output could be spent by anyone.
func (c Contract) OutputScript(p Params, form OutputForm) ([]byte, error) {
	hash, err := c.scriptHash(p, form)
	if err != nil {
		return nil, err
	}
	if form == P2SH {
		return append(append([]byte{opHash160, 20}, hash...), opEqual), nil
	}
	return append([]byte{op0, 32}, hash...), nil
}

// Address returns the address of the output OutputScript describes, on the
// network of p.
func (c Contract) Address(p Params, form OutputForm) (string, error) {
	hash, err := c.scriptHash(p, form)
	if err != nil {
		return "", err
	}
	if form == P2SH {
		return base58Check(p.scriptVersion, hash), nil
	}
	return bech32WitnessV0(p.witnessHRP, hash), nil
}

// scriptHash is the hash of the contract that an output of the given form
// holds: the HASH160 for P2SH, the SHA-256 for P2WSH. Every refusal of the
// output script and of the address is made here.
func (c Contract) scriptHash(p Params, form OutputForm) ([]byte, error) {
	if p.chain == "" {
		return nil, errors.New("otherchain: the parameters did not come from ParamsFor")
	}
	script, err := c.Script()
	if err != nil {
		return nil, err
	}
	switch form {
	case P2SH:
		hash := hash160(script)
		return hash[:], nil
	case P2WSH:
		if p.witnessHRP == "" {
			return nil, fmt.Errorf("otherchain: %s has no witness outputs", p.chain)
		}
		hash := sha256.Sum256(script)
		return hash[:], nil
	}
	return nil, fmt.Errorf("otherchain: output form %d is neither P2SH nor P2WSH", form)
}

// hash160 is the RIPEMD-160 of the SHA-256 of b, the hash the three chains
// take of a script for a pay-to-script-hash output.
func hash160(b []byte) [20]byte {
	sum := sha256.Sum256(b)
	h := ripemd160.New() //nolint:gosec // the chains' consensus rule fixes the hash function
	h.Write(sum[:])
	var out [20]byte
	copy(out[:], h.Sum(nil))
	return out
}

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// base58Check encodes a version byte and a payload with the four-byte
// checksum of a legacy address: the first four bytes of the double SHA-256.
func base58Check(version byte, payload []byte) string {
	raw := append([]byte{version}, payload...)
	first := sha256.Sum256(raw)
	second := sha256.Sum256(first[:])
	raw = append(raw, second[:4]...)

	// The digits come out lowest first; the leading zero bytes, each written
	// as the alphabet's first character, come last, and the whole is reversed.
	n := new(big.Int).SetBytes(raw)
	radix, digit := big.NewInt(58), new(big.Int)
	var out []byte
	for n.Sign() > 0 {
		n.DivMod(n, radix, digit)
		out = append(out, base58Alphabet[digit.Int64()])
	}
	for _, b := range raw {
		if b != 0 {
			break
		}
		out = append(out, base58Alphabet[0])
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

const bech32Alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

// bech32WitnessV0 encodes a version 0 witness program as a bech32 address
// (BIP173): the prefix, the separator, the version, the program in groups of
// five bits, and a six-character checksum over all of them.
func bech32WitnessV0(hrp string, program []byte) string {
	data := []byte{0} // the witness version
	var acc uint32
	var bits uint
	for _, b := range program {
		acc = acc<<8 | uint32(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			data = append(data, byte(acc>>bits)&31)
		}
	}
	if bits > 0 {
		data = append(data, byte(acc<<(5-bits))&31)
	}

	values := make([]byte, 0, 2*len(hrp)+1+len(data)+6)
	for i := 0; i < len(hrp); i++ {
		values = append(values, hrp[i]>>5)
	}
	values = append(values, 0)
	for i := 0; i < len(hrp); i++ {
		values = append(values, hrp[i]&31)
	}
	values = append(values, data...)
	values = append(values, 0, 0, 0, 0, 0, 0)
	checksum := bech32Polymod(values) ^ 1

	out := append([]byte(hrp), '1')
	for _, d := range data {
		out = append(out, bech32Alphabet[d])
	}
	for i := 0; i < 6; i++ {
		out = append(out, bech32Alphabet[(checksum>>(5*(5-i)))&31])
	}
	return string(out)
}

// bech32Polymod is the checksum polynomial of BIP173 over five-bit values.
func bech32Polymod(values []byte) uint32 {
	generator := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>i)&1 == 1 {
				chk ^= generator[i]
			}
		}
	}
	return chk
}
