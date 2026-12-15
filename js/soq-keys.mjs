// Soqucoin (SOQ) keys and addresses for an exchange, in Node.js.
//
// One dependency: @noble/post-quantum (ML-DSA-44, FIPS 204), its version pinned in package.json. Hashes come from node:crypto.
//
//   seedForIndex(master, network, index)  the 32-byte seed of one deposit index
//   addressFromSeed(seed, network)        the deposit address, or null if the node refuses the key
//   seedKey(seed, network)                the seed in the form signrawtransaction reads
//
// The rules match the Go SDK in this repository (keys/seed.go, keys/keys.go) and the node
// (src/base58.cpp, CBitcoinSecret::GetKey). test.mjs checks them against vectors.json, and
// keys/js_vectors_test.go holds vectors.json to the Go SDK.
import { createHash, createHmac } from 'node:crypto';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';

// Address prefix (bech32m) and the version byte of a seed key (base58check), per network.
export const NETWORKS = {
  mainnet: { hrp: 'sq', keyPrefix: 0x9e },
  stagenet: { hrp: 'ssq', keyPrefix: 0xfd },
  regtest: { hrp: 'sq', keyPrefix: 0xef },
};

const SEED_DOMAIN = 'soqucoin-sdk/keys/seed/v2/';
const MIN_MASTER = 32;

function net(network) {
  const n = NETWORKS[network];
  if (!n) throw new Error(`unknown network ${network}`);
  return n;
}

// seed = HMAC-SHA256(master, "soqucoin-sdk/keys/seed/v2/" || hrp || "/" || uint32be(index)).
// The master is at least 32 bytes of secret random data from your key store.
export function seedForIndex(master, network, index) {
  if (!(master instanceof Uint8Array)) throw new Error('master must be bytes (Uint8Array or Buffer), not a string');
  if (master.length < MIN_MASTER) throw new Error('master shorter than 32 bytes');
  if (!Number.isInteger(index) || index < 0 || index > 0xffffffff) throw new Error('index out of range');
  const idx = Buffer.alloc(4);
  idx.writeUInt32BE(index);
  return new Uint8Array(
    createHmac('sha256', master).update(SEED_DOMAIN).update(net(network).hrp).update('/').update(idx).digest()
  );
}

// The deposit address of a seed: bech32m, witness version 1, program SHA-256 of the 1,312-byte public
// key. Returns null when the public key begins with 0xFF: the node treats that byte as its invalid-key
// marker, so coins sent there can never be spent. Skip that index and use the next one.
export function addressFromSeed(seed, network) {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error('seed must be 32 bytes');
  const { publicKey } = ml_dsa44.keygen(seed);
  if (publicKey[0] === 0xff) return null;
  const program = createHash('sha256').update(publicKey).digest();
  return bech32mEncode(net(network).hrp, 1, program);
}

// The seed as signrawtransaction takes it in privkeys: base58check(prefix || seed || 0x02).
export function seedKey(seed, network) {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error('seed must be 32 bytes');
  return base58check(Uint8Array.from([net(network).keyPrefix, ...seed, 0x02]));
}

// ---- encodings ----

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function base58check(payload) {
  const h = createHash('sha256').update(createHash('sha256').update(payload).digest()).digest();
  const bytes = Uint8Array.from([...payload, ...h.subarray(0, 4)]);
  let n = BigInt('0x' + Buffer.from(bytes).toString('hex'));
  let out = '';
  while (n > 0n) {
    out = B58[Number(n % 58n)] + out;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    out = '1' + out;
  }
  return out;
}

const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32M = 0x2bc830a3;

function polymod(values) {
  const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= G[i];
  }
  return chk >>> 0;
}

function toWords(bytes) {
  let acc = 0;
  let bits = 0;
  const out = [];
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out.push((acc >>> bits) & 31);
    }
  }
  if (bits > 0) out.push((acc << (5 - bits)) & 31);
  return out;
}

function bech32mEncode(hrp, version, program) {
  const data = [version, ...toWords(program)];
  const hrpExp = [...hrp].map((c) => c.charCodeAt(0) >> 5).concat([0], [...hrp].map((c) => c.charCodeAt(0) & 31));
  const mod = polymod([...hrpExp, ...data, 0, 0, 0, 0, 0, 0]) ^ BECH32M;
  const checksum = [0, 1, 2, 3, 4, 5].map((i) => (mod >>> (5 * (5 - i))) & 31);
  return hrp + '1' + [...data, ...checksum].map((d) => CHARSET[d]).join('');
}
