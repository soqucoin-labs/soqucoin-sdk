// A SOQ withdrawal over the node's JSON-RPC, in three calls:
// createrawtransaction, signrawtransaction (the seed key in privkeys), sendrawtransaction.
//
// Run the node with disablewallet=1 and txindex=1, and keep RPC bound to localhost:
// the seed key travels inside the signrawtransaction request.
//
// The limits are the Go SDK's, so a withdrawal this file sends is one the SDK would also build.
import { seedKey } from './soq-keys.mjs';

export const MAX_INPUTS = 25; // utxo.MaxInputsPerTX
export const MAX_TX_WEIGHT = 100_000; // tx.MaxTxLaneWeight, weight counted as four times the vsize
export const MAX_FEE_SHORS = 200_000_000n; // tx.MaxFeeShors, 2 SOQ
export const MAX_FEE_RATE = 100_000n; // tx.MaxFeeRateShorsPerVB, shors per vbyte
export const MIN_FEE_RATE = 1_000n; // types.RecommendedFeeRate, the default miner's inclusion floor
export const MIN_OUTPUT = 1_000_000n; // tx.MinPaymentValue of an address output (tx.SoftDustLimit), 0.01 SOQ

const SHORS_PER_SOQ = 100_000_000n;

// A node amount in SOQ as BigInt shors. rpcClient hands amounts over as the decimal text the
// node wrote, read here digit by digit. A JSON number is refused when it cannot carry the exact
// shor count, so no amount is ever rounded.
export function toShors(value) {
  if (typeof value === 'string') {
    const m = /^(\d{1,11})(?:\.(\d{1,8}))?$/.exec(value);
    if (!m) throw new Error(`amount ${value} is not an exact shor count`);
    return BigInt(m[1]) * SHORS_PER_SOQ + BigInt((m[2] ?? '').padEnd(8, '0'));
  }
  const shors = Math.round(value * 1e8);
  if (typeof value !== 'number' || !Number.isSafeInteger(shors) || shors / 1e8 !== value) {
    throw new Error(`amount ${value} is not an exact shor count`);
  }
  return BigInt(shors);
}

// BigInt shors as the decimal string the node's AmountFromValue reads.
export function formatSOQ(shors) {
  const frac = (shors % SHORS_PER_SOQ).toString().padStart(8, '0');
  return `${shors / SHORS_PER_SOQ}.${frac}`;
}

// JSON text with each number that has a fraction or an exponent turned into a string, so an
// amount reaches toShors as the node wrote it. Strings are matched first and left as they are.
function quoteDecimals(text) {
  return text.replace(/"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g, (m) =>
    m[0] === '"' || !/[.eE]/.test(m) ? m : `"${m}"`);
}

const LOOPBACK = new Set(['localhost', '127.0.0.1', '[::1]']);

// Seed keys travel in these requests. Plain http is refused unless the node is on this host,
// and a redirect is refused so no request is forwarded elsewhere. Decimal numbers in a result
// come back as strings.
export function rpcClient(url, user, password) {
  const { protocol, hostname } = new URL(url);
  if (protocol !== 'https:' && !(protocol === 'http:' && LOOPBACK.has(hostname))) {
    throw new Error(`${url}: use a node on this host, or https`);
  }
  const auth = 'Basic ' + Buffer.from(`${user}:${password}`).toString('base64');
  return async (method, params = []) => {
    const res = await fetch(url, {
      method: 'POST',
      redirect: 'error',
      headers: { 'content-type': 'application/json', authorization: auth },
      body: JSON.stringify({ jsonrpc: '1.0', id: method, method, params }),
    });
    const body = JSON.parse(quoteDecimals(await res.text()));
    if (body?.error) throw new Error(`${method}: ${body.error.message} (code ${body.error.code})`);
    if (!body || !('result' in body)) throw new Error(`${method}: HTTP ${res.status}, not a JSON-RPC reply`);
    return body.result;
  };
}

// inputs:  [{ txid, vout, seed }]  coins you hold, each with the 32-byte seed of its address
// outputs: { address: shors }      BigInt shors to the payee and to your change
// The fee is the inputs minus the outputs. It is refused above MAX_FEE_SHORS or MAX_FEE_RATE,
// and below MIN_FEE_RATE on the signed vsize: peers relay from 100 shors a vbyte, a default miner
// includes from 1,000.
// Each output is MIN_OUTPUT or more: peers refuse a smaller one, so fold small change into the fee.
// Returns the txid. testmempoolaccept runs before the send, so a refusal sends nothing.
// An error from the send carries txid and hex: look the txid up before spending other coins.
export async function withdraw(rpc, network, inputs, outputs) {
  if (inputs.length === 0) throw new Error('no inputs');
  if (inputs.length > MAX_INPUTS) throw new Error(`over ${MAX_INPUTS} inputs: consolidate first`);
  const outpoints = new Set(inputs.map(({ txid, vout }) => `${txid}:${vout}`));
  if (outpoints.size !== inputs.length) throw new Error('an input is listed twice');

  let paid = 0n;
  const amounts = {};
  for (const [address, shors] of Object.entries(outputs)) {
    if (typeof shors !== 'bigint' || shors <= 0n) throw new Error(`output to ${address} must be positive BigInt shors`);
    if (shors < MIN_OUTPUT) throw new Error(`output to ${address} is below ${formatSOQ(MIN_OUTPUT)} SOQ: peers refuse it`);
    paid += shors;
    amounts[address] = formatSOQ(shors);
  }
  if (paid === 0n) throw new Error('no outputs');

  let held = 0n;
  const prevtxs = [];
  for (const { txid, vout } of inputs) {
    const out = await rpc('gettxout', [txid, vout, true]);
    if (!out) throw new Error(`${txid}:${vout} is spent or unknown`);
    const value = toShors(out.value);
    held += value;
    prevtxs.push({ txid, vout, scriptPubKey: out.scriptPubKey.hex, amount: formatSOQ(value) });
  }
  const fee = held - paid;
  if (fee < 0n) throw new Error(`outputs exceed inputs by ${formatSOQ(-fee)} SOQ`);
  if (fee > MAX_FEE_SHORS) throw new Error(`fee ${formatSOQ(fee)} SOQ is above ${formatSOQ(MAX_FEE_SHORS)}: check the change output`);

  const raw = await rpc('createrawtransaction', [inputs.map(({ txid, vout }) => ({ txid, vout })), amounts]);
  const keys = [...new Set(inputs.map(({ seed }) => seedKey(seed, network)))];
  const signed = await rpc('signrawtransaction', [raw, prevtxs, keys]);
  if (!signed.complete) throw new Error(`signing incomplete: ${JSON.stringify(signed.errors)}`);

  const { txid, vsize } = await rpc('decoderawtransaction', [signed.hex]);
  if (!Number.isSafeInteger(vsize) || vsize <= 0) throw new Error('decoderawtransaction returned no vsize');
  if (vsize * 4 > MAX_TX_WEIGHT) throw new Error(`weight ${vsize * 4} is above ${MAX_TX_WEIGHT}: fewer inputs`);
  if (fee > MAX_FEE_RATE * BigInt(vsize)) throw new Error(`fee rate above ${MAX_FEE_RATE} shors per vbyte`);
  if (fee < MIN_FEE_RATE * BigInt(vsize)) throw new Error(`fee below ${MIN_FEE_RATE * BigInt(vsize)} shors: ${MIN_FEE_RATE} shors a vbyte of ${vsize}`);

  const [check] = await rpc('testmempoolaccept', [[signed.hex]]);
  if (!check.allowed) throw new Error(`refused: ${check['reject-reason']}`);
  try {
    const sent = await rpc('sendrawtransaction', [signed.hex]);
    if (sent !== txid) throw new Error(`sendrawtransaction returned ${JSON.stringify(sent)}, not ${txid}`);
    return sent;
  } catch (err) {
    throw Object.assign(err, { txid, hex: signed.hex });
  }
}
