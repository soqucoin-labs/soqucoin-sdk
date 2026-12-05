package otherchain

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// vectors mirrors testdata/vectors.json. Each value's origin is stated in the
// file itself.
type vectors struct {
	Contract struct {
		Secret        string `json:"secret"`
		SecretHash    string `json:"secret_hash"`
		ClaimKeyHash  string `json:"claim_key_hash"`
		RefundKeyHash string `json:"refund_key_hash"`
		LockTime      uint32 `json:"lock_time"`
		LockUnit      string `json:"lock_unit"`
		Script        string `json:"script"`
		P2SHScript    string `json:"p2sh_script"`
		P2WSHScript   string `json:"p2wsh_script"`
	} `json:"contract"`
	ReferenceFirstForm struct {
		Script                string `json:"script"`
		BitcoinTestnetAddress string `json:"bitcoin_testnet_address"`
		ClaimScriptSig        string `json:"claim_script_sig"`
	} `json:"reference_first_form"`
	BIP173 struct {
		Script                string `json:"script"`
		BitcoinMainnetAddress string `json:"bitcoin_mainnet_address"`
		BitcoinTestnetAddress string `json:"bitcoin_testnet_address"`
	} `json:"bip173"`
	Addresses []struct {
		Chain   string `json:"chain"`
		Network string `json:"network"`
		Form    string `json:"form"`
		Address string `json:"address"`
	} `json:"addresses"`
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	return v
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

// vectorContract is the contract of testdata/vectors.json as the package's
// own type.
func vectorContract(t *testing.T, v vectors) Contract {
	t.Helper()
	c := Contract{LockTime: v.Contract.LockTime}
	copy(c.SecretHash[:], mustHex(t, v.Contract.SecretHash))
	copy(c.ClaimKeyHash[:], mustHex(t, v.Contract.ClaimKeyHash))
	copy(c.RefundKeyHash[:], mustHex(t, v.Contract.RefundKeyHash))
	switch v.Contract.LockUnit {
	case "height":
		c.LockUnit = Height
	case "time":
		c.LockUnit = UnixTime
	default:
		t.Fatalf("vector lock unit %q", v.Contract.LockUnit)
	}
	return c
}
