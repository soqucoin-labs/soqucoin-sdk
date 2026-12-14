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

const SHORS_PER_SOQ = 100_000_000n;

// A node amount (a JSON number in SOQ) as BigInt shors. Refused when the number cannot carry
// the exact shor count, so no amount is ever rounded.
export function toShors(value) {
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

export function rpcClient(url, user, password) {
  const auth = 'Basic ' + Buffer.from(`${user}:${password}`).toString('base64');
  return async (method, params = []) => {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: auth },
      body: JSON.stringify({ jsonrpc: '1.0', id: method, method, params }),
    });
    const body = await res.json();
    if (body.error) throw new Error(`${method}: ${body.error.message} (code ${body.error.code})`);
    return body.result;
  };
}

// inputs:  [{ txid, vout, seed }]  coins you hold, each with the 32-byte seed of its address
// outputs: { address: shors }      BigInt shors to the payee and to your change
// The fee is the inputs minus the outputs. It is refused above MAX_FEE_SHORS or MAX_FEE_RATE.
// Returns the txid. testmempoolaccept runs before the send, so a refusal sends nothing.
export async function withdraw(rpc, network, inputs, outputs) {
  if (inputs.length === 0) throw new Error('no inputs');
  if (inputs.length > MAX_INPUTS) throw new Error(`over ${MAX_INPUTS} inputs: consolidate first`);
  const outpoints = new Set(inputs.map(({ txid, vout }) => `${txid}:${vout}`));
  if (outpoints.size !== inputs.length) throw new Error('an input is listed twice');

  let paid = 0n;
  const amounts = {};
  for (const [address, shors] of Object.entries(outputs)) {
    if (typeof shors !== 'bigint' || shors <= 0n) throw new Error(`output to ${address} must be positive BigInt shors`);
    paid += shors;
    amounts[address] = formatSOQ(shors);
  }
  if (paid === 0n) throw new Error('no outputs');

  let held = 0n;
  const prevtxs = [];
  for (const { txid, vout } of inputs) {
    const out = await rpc('gettxout', [txid, vout, true]);
    if (!out) throw new Error(`${txid}:${vout} is spent or unknown`);
    held += toShors(out.value);
    prevtxs.push({ txid, vout, scriptPubKey: out.scriptPubKey.hex, amount: out.value });
  }
  const fee = held - paid;
  if (fee < 0n) throw new Error(`outputs exceed inputs by ${formatSOQ(-fee)} SOQ`);
  if (fee > MAX_FEE_SHORS) throw new Error(`fee ${formatSOQ(fee)} SOQ is above ${formatSOQ(MAX_FEE_SHORS)}: check the change output`);

  const raw = await rpc('createrawtransaction', [inputs.map(({ txid, vout }) => ({ txid, vout })), amounts]);
  const keys = [...new Set(inputs.map(({ seed }) => seedKey(seed, network)))];
  const signed = await rpc('signrawtransaction', [raw, prevtxs, keys]);
  if (!signed.complete) throw new Error(`signing incomplete: ${JSON.stringify(signed.errors)}`);

  const { vsize } = await rpc('decoderawtransaction', [signed.hex]);
  if (!Number.isSafeInteger(vsize) || vsize <= 0) throw new Error('decoderawtransaction returned no vsize');
  if (vsize * 4 > MAX_TX_WEIGHT) throw new Error(`weight ${vsize * 4} is above ${MAX_TX_WEIGHT}: fewer inputs`);
  if (fee > MAX_FEE_RATE * BigInt(vsize)) throw new Error(`fee rate above ${MAX_FEE_RATE} shors per vbyte`);

  const [check] = await rpc('testmempoolaccept', [[signed.hex]]);
  if (!check.allowed) throw new Error(`refused: ${check['reject-reason']}`);
  return rpc('sendrawtransaction', [signed.hex]);
}
