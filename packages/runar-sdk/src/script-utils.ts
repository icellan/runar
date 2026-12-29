// ---------------------------------------------------------------------------
// runar-sdk/script-utils.ts — Script utilities
// ---------------------------------------------------------------------------

import { Hash, Utils } from '@bsv/sdk';
import type { RunarArtifact } from 'runar-ir-schema';
import { abiValueEncoding } from 'runar-ir-schema';
import { findLastOpReturn } from './state.js';
import { MalformedScriptError } from './errors.js';
import { findInscriptionEnvelope } from './ordinals/envelope.js';
import { encodeScriptNumber } from './contract.js';

/**
 * Hash a 66- or 130-char hex secp256k1 public key into its 40-char hex
 * hash160 (RIPEMD160(SHA256(pubkey))). Used as the `changePKH` argument
 * to contract methods and as the input to `buildP2PKHScript`.
 */
export function pubkeyToPKH(pubkeyHex: string): string {
  return Utils.toHex(Hash.hash160(Utils.toArray(pubkeyHex, 'hex')));
}

/**
 * Build a standard P2PKH locking script hex from an address, pubkey hash,
 * or public key.
 *
 *   OP_DUP OP_HASH160 OP_PUSH20 <pubKeyHash> OP_EQUALVERIFY OP_CHECKSIG
 *   76      a9         14        <20 bytes>    88              ac
 *
 * Accepted input formats:
 * - 40-char hex: treated as raw 20-byte pubkey hash (hash160)
 * - 66-char hex: compressed public key (auto-hashed via hash160)
 * - 130-char hex: uncompressed public key (auto-hashed via hash160)
 * - Other: decoded as Base58Check P2PKH address (mainnet version 0x00, or
 *   testnet/regtest version 0x6f), payload required to be exactly 20 bytes
 *
 * Round-three audit M-2: the Base58Check branch used to concatenate whatever
 * payload came back, with no length and no version check — @bsv/sdk verifies
 * the checksum, and nothing else. Three measured consequences:
 *
 * - a WIF private key (version 0x80, 33-byte payload) produced a 38-byte
 *   script whose trailing push runs off the end: unparseable, and any change
 *   sent there is permanently unspendable;
 * - an xpub (version 0x0488B21E, 78-byte payload) produced an 82-byte script
 *   with no error raised at all;
 * - a P2SH address (version 0x05 / 0xc4) produced a syntactically PERFECT
 *   25-byte script that is a burn — the payload is a script hash, and only
 *   the version byte says so.
 *
 * All three are reachable from `DeployOptions.changeAddress` /
 * `CallOptions.changeAddress`, which are public caller-supplied fields. Six
 * peer tiers already gate this; Java's `Base58Check.decodeP2PKH` checks both
 * length and version, and is the shape followed here.
 */
export function buildP2PKHScript(addressOrPubKey: string): string {
  let pubKeyHash: string;

  if (/^[0-9a-fA-F]{40}$/.test(addressOrPubKey)) {
    // Already a raw 20-byte pubkey hash in hex
    pubKeyHash = addressOrPubKey;
  } else if (/^[0-9a-fA-F]{66}$/.test(addressOrPubKey) || /^[0-9a-fA-F]{130}$/.test(addressOrPubKey)) {
    // Compressed (33 bytes) or uncompressed (65 bytes) public key — hash it
    pubKeyHash = pubkeyToPKH(addressOrPubKey);
  } else {
    // Decode Base58Check address to extract the 20-byte pubkey hash. The
    // checksum is verified by `fromBase58Check` itself (it throws
    // `Invalid checksum`); length and version are checked here (M-2).
    const decoded = Utils.fromBase58Check(addressOrPubKey);
    const dataHex = typeof decoded.data === 'string'
      ? decoded.data
      : Utils.toHex(decoded.data);
    const prefixHex = typeof decoded.prefix === 'string'
      ? decoded.prefix
      : Utils.toHex(decoded.prefix);

    if (dataHex.length !== 40) {
      throw new Error(
        `buildP2PKHScript: '${addressOrPubKey}' is not a P2PKH address — its Base58Check ` +
          `payload is ${dataHex.length / 2} bytes, expected 20. A WIF private key, an ` +
          'xpub/xprv, or any other Base58Check string is not an address; pass a P2PKH ' +
          'address, a 40-char hash160, or a 66-/130-char public key.',
      );
    }
    if (prefixHex !== '00' && prefixHex !== '6f') {
      throw new Error(
        `buildP2PKHScript: '${addressOrPubKey}' is not a P2PKH address — Base58Check ` +
          `version byte 0x${prefixHex}, expected 0x00 (mainnet) or 0x6f (testnet/regtest). ` +
          'A P2SH address (0x05 / 0xc4) carries a SCRIPT hash: wrapping it in a P2PKH ' +
          'script produces a well-formed script that burns the output.',
      );
    }
    pubKeyHash = dataHex;
  }

  return '76a914' + pubKeyHash + '88ac';
}

/**
 * N-426: shared cross-SDK refusal text. A stateful covenant rebuilds its change
 * output from `_changePKH` = hash160(changePubKey ?? signer pubkey), so a
 * `changeAddress` naming a different key builds a spend the network rejects.
 * Byte-identical in all seven SDKs (conformance/sdk-call/n426-change-address-guard.json).
 */
export function changeAddressMismatchMessage(changeAddress: string): string {
  return (
    `changeAddress ${changeAddress} does not match the change key the covenant enforces ` +
    "(hash160 of changePubKey, or of the signer's key when changePubKey is unset); " +
    'pass changePubKey for that address'
  );
}

/**
 * N-426: throw unless P2PKH(changeAddress) equals P2PKH(changePKHHex). Called
 * before any signing or broadcast on a stateful method that takes `_changePKH`.
 */
export function assertChangeAddressMatchesCovenantKey(
  changeAddress: string,
  changePKHHex: string,
): void {
  if (buildP2PKHScript(changeAddress).toLowerCase() !== buildP2PKHScript(changePKHHex).toLowerCase()) {
    throw new Error(changeAddressMismatchMessage(changeAddress));
  }
}

/** F-0072: shared refusal text for a `fundingSigner` without a `changeAddress`. */
export function fundingSignerNeedsChangeAddress(where: string): string {
  return (
    `${where}: fundingSigner is set without changeAddress. The funding signer's coins pay for this ` +
    'transaction, so name the address that gets the change'
  );
}

// ---------------------------------------------------------------------------
// Constructor arg extraction
// ---------------------------------------------------------------------------

/**
 * Throw {@link MalformedScriptError} unless `chars` hex chars are available
 * from `offset` (F-238). Mirrors the Java tier's `ScriptUtils.need` guard —
 * already used for the on-chain state-section reader — applied here to the
 * push-data reader used by constructor-arg extraction and artifact matching.
 */
function need(hex: string, offset: number, chars: number, what: string): void {
  if (offset + chars > hex.length) {
    const remaining = Math.max(0, hex.length - offset);
    throw new MalformedScriptError(
      `readScriptElement: truncated script — ${what} runs past the end ` +
        `(needs ${chars / 2} byte(s) at hex offset ${offset}, only ${remaining / 2} remain)`,
    );
  }
}

function readScriptElement(
  hex: string,
  offset: number,
): { dataHex: string; totalHexChars: number; opcode: number } {
  need(hex, offset, 2, 'push opcode');
  const opcode = parseInt(hex.slice(offset, offset + 2), 16);
  if (Number.isNaN(opcode)) {
    throw new MalformedScriptError(`readScriptElement: non-hex byte at hex offset ${offset}`);
  }

  if (opcode === 0x00) return { dataHex: '', totalHexChars: 2, opcode };
  if (opcode >= 0x01 && opcode <= 0x4b) {
    const dataLen = opcode * 2;
    need(hex, offset, 2 + dataLen, 'push payload');
    return { dataHex: hex.slice(offset + 2, offset + 2 + dataLen), totalHexChars: 2 + dataLen, opcode };
  }
  if (opcode === 0x4c) {
    need(hex, offset, 4, 'OP_PUSHDATA1 length prefix');
    const len = parseInt(hex.slice(offset + 2, offset + 4), 16);
    const dataLen = len * 2;
    need(hex, offset, 4 + dataLen, 'OP_PUSHDATA1 payload');
    return { dataHex: hex.slice(offset + 4, offset + 4 + dataLen), totalHexChars: 4 + dataLen, opcode };
  }
  if (opcode === 0x4d) {
    need(hex, offset, 6, 'OP_PUSHDATA2 length prefix');
    const lo = parseInt(hex.slice(offset + 2, offset + 4), 16);
    const hi = parseInt(hex.slice(offset + 4, offset + 6), 16);
    const len = lo | (hi << 8);
    const dataLen = len * 2;
    need(hex, offset, 6 + dataLen, 'OP_PUSHDATA2 payload');
    return { dataHex: hex.slice(offset + 6, offset + 6 + dataLen), totalHexChars: 6 + dataLen, opcode };
  }
  if (opcode === 0x4e) {
    need(hex, offset, 10, 'OP_PUSHDATA4 length prefix');
    const b0 = parseInt(hex.slice(offset + 2, offset + 4), 16);
    const b1 = parseInt(hex.slice(offset + 4, offset + 6), 16);
    const b2 = parseInt(hex.slice(offset + 6, offset + 8), 16);
    const b3 = parseInt(hex.slice(offset + 8, offset + 10), 16);
    // N-317: unsigned. `b3 << 24` is a signed 32-bit shift, so a length
    // >= 0x80000000 went negative and slipped past `need`.
    const len = (b0 | (b1 << 8) | (b2 << 16)) + b3 * 0x1000000;
    const dataLen = len * 2;
    need(hex, offset, 10 + dataLen, 'OP_PUSHDATA4 payload');
    return { dataHex: hex.slice(offset + 10, offset + 10 + dataLen), totalHexChars: 10 + dataLen, opcode };
  }
  return { dataHex: '', totalHexChars: 2, opcode };
}

export function decodeScriptNumber(dataHex: string): bigint {
  if (dataHex.length === 0) return 0n;
  const bytes: number[] = [];
  for (let i = 0; i < dataHex.length; i += 2) bytes.push(parseInt(dataHex.slice(i, i + 2), 16));
  const negative = (bytes[bytes.length - 1]! & 0x80) !== 0;
  bytes[bytes.length - 1]! &= 0x7f;
  // N-320: one BigInt parse of the big-endian hex. Shifting a byte in at a
  // time is quadratic: a 1 MiB constructor arg held fromUtxo for minutes.
  let beHex = '';
  for (let i = bytes.length - 1; i >= 0; i--) beHex += bytes[i]!.toString(16).padStart(2, '0');
  const result = BigInt('0x' + beHex);
  if (result === 0n) return 0n;
  return negative ? -result : result;
}

function interpretScriptElement(opcode: number, dataHex: string, type: string): unknown {
  // Table-driven, NOT a hand-maintained `case` list: every spelling the
  // compiler can emit must land in the right branch, and the two that did not
  // (`RabinSig`/`RabinPubKey`, and the canonical `boolean`) each turned a
  // value into a hex string here. `abiValueEncoding` is the same table the
  // compiler stamps `ConstructorSlot.valueEncoding` from, so a new alias can
  // only ever be added in one place.
  switch (abiValueEncoding(type)) {
    case 'scriptnum': {
      if (opcode === 0x00) return 0n;
      if (opcode >= 0x51 && opcode <= 0x60) return BigInt(opcode - 0x50);
      if (opcode === 0x4f) return -1n;
      return decodeScriptNumber(dataHex);
    }
    case 'bool': {
      if (opcode === 0x00) return false;
      if (opcode === 0x51) return true;
      return dataHex !== '00';
    }
    default: {
      // S1: a ByteString (or other non-numeric) ctor arg whose 1-byte value
      // was MINIMALDATA-encoded as OP_1..OP_16 / OP_1NEGATE carries no
      // separate data bytes in the script — `readScriptElement` reports an
      // empty `dataHex` for these opcodes (they aren't direct pushes or
      // OP_PUSHDATA*). The opcode itself IS the value; reconstruct it
      // instead of forwarding the (empty) dataHex. OP_0 correctly falls
      // through to `dataHex` (the empty string), matching OP_0's true
      // semantics (pushes `[]`, not a 1-byte `0x00`).
      if (opcode >= 0x51 && opcode <= 0x60) return (opcode - 0x50).toString(16).padStart(2, '0');
      if (opcode === 0x4f) return '81';
      return dataHex;
    }
  }
}

/**
 * Extract constructor argument values from a compiled on-chain script.
 *
 * Uses `artifact.constructorSlots` to locate each constructor arg at its
 * byte offset, reads the push data, and deserializes according to the
 * ABI param type.
 */
export function extractConstructorArgs(
  artifact: RunarArtifact,
  scriptHex: string,
): Record<string, unknown> {
  if (!artifact.constructorSlots || artifact.constructorSlots.length === 0) return {};

  let codeHex = scriptHex;
  if (artifact.stateFields && artifact.stateFields.length > 0) {
    const opReturnPos = findLastOpReturn(scriptHex);
    if (opReturnPos !== -1) codeHex = scriptHex.slice(0, opReturnPos);
  }

  // Walk EVERY slot in byte order. A constructor param referenced more than
  // once in the contract body emits one slot per reference, and each
  // occurrence's encoded width contributes to the cumulative offset shift —
  // deduplicating before the walk drops those widths and mis-aligns every
  // later slot on artifacts with repeated references. The VALUE is taken
  // from the first occurrence per param. A codeSepIndex slot is a placeholder
  // too: its baked value can be wider than one byte, so it is walked for its
  // width only (paramIndex -1).
  const slots: Array<{ byteOffset: number; paramIndex: number }> = [
    ...artifact.constructorSlots,
    ...(artifact.codeSepIndexSlots ?? []).map((s) => ({ byteOffset: s.byteOffset, paramIndex: -1 })),
  ].sort((a, b) => a.byteOffset - b.byteOffset);

  const result: Record<string, unknown> = {};
  const assigned = new Set<number>();
  let cumulativeShift = 0;

  for (const slot of slots) {
    const adjustedHexOffset = (slot.byteOffset + cumulativeShift) * 2;
    const elem = readScriptElement(codeHex, adjustedHexOffset);
    // Template placeholders are exactly 1 byte, so the shift contributed by
    // each occurrence is its encoded width minus that byte.
    cumulativeShift += elem.totalHexChars / 2 - 1;
    if (slot.paramIndex < 0) continue;
    // Deploy only ever writes a push or a small-integer opcode at a
    // constructor slot; any other opcode would otherwise be reported as a
    // value the script does not hold ('', 0n or true by type). Checked at
    // every occurrence, not just the first.
    if (!isPushOpcode(elem.opcode)) {
      throw new MalformedScriptError(
        `extractConstructorArgs: opcode 0x${elem.opcode.toString(16).padStart(2, '0')} at the constructor slot ` +
          `at template byte ${slot.byteOffset} is not a push`,
      );
    }
    if (assigned.has(slot.paramIndex)) continue;
    assigned.add(slot.paramIndex);
    const param = artifact.abi.constructor.params[slot.paramIndex];
    if (!param) continue;
    result[param.name] = interpretScriptElement(elem.opcode, elem.dataHex, param.type);
  }

  return result;
}

// ---------------------------------------------------------------------------
// Script matching
// ---------------------------------------------------------------------------

/**
 * True when `scriptHex` is exactly a 25-byte P2PKH script. Providers list only
 * such outputs as funding (F-0198): an ordinal or token output also pays the
 * address, and spending it as a fee input destroys the inscription or token.
 */
export function isBareP2PKHScript(scriptHex: string): boolean {
  return /^76a914[0-9a-f]{40}88ac$/i.test(scriptHex);
}

/** True when `hex` is an even-length string of hex digits (N-317). */
export function isHexBytes(hex: string): boolean {
  return hex.length % 2 === 0 && /^[0-9a-fA-F]*$/.test(hex);
}

/**
 * Determine whether a given on-chain script was produced from the given
 * contract artifact (regardless of what constructor args were used).
 */
export function matchesArtifact(
  artifact: RunarArtifact,
  scriptHex: string,
): boolean {
  return matchTemplate(artifact, scriptHex, false);
}

/**
 * True when the SDK could have deployed `scriptHex` from `artifact` (F-0308):
 * what `matchesArtifact` accepts, in either hex case, and the same with one
 * inscription envelope at the end of the code part (`withInscription`).
 */
export function isDeployedFromArtifact(artifact: RunarArtifact, scriptHex: string): boolean {
  return matchTemplate(artifact, scriptHex.toLowerCase(), true);
}

function matchTemplate(artifact: RunarArtifact, scriptHex: string, allowInscription: boolean): boolean {
  // N-317: a provider-supplied script is untrusted. Refuse anything that is
  // not whole bytes of hex up front, so no reader below sees a partial byte
  // (`parseInt('0g', 16)` is 0) and every tier makes the same call.
  if (!isHexBytes(scriptHex)) {
    throw new MalformedScriptError('matchesArtifact: script is not an even-length hex string');
  }
  let codeHex = scriptHex;
  // A stateful contract is deployed with an OP_RETURN and its state after the
  // code part, so a script with no OP_RETURN after it is not a deployment.
  // Only the OP_RETURN's presence is checked here, not the state's length.
  let missingState = false;
  if (artifact.stateFields && artifact.stateFields.length > 0) {
    const opReturnPos = findLastOpReturn(scriptHex);
    if (opReturnPos !== -1) codeHex = scriptHex.slice(0, opReturnPos);
    else missingState = true;
  }

  const template = artifact.script;
  // `tail` is what follows the template in the code part.
  const tailAllowed = (tail: string): boolean => {
    if (tail === '') return true;
    const envelope = allowInscription ? findInscriptionEnvelope(tail) : null;
    return envelope !== null && envelope.startHex === 0 && envelope.endHex === tail.length;
  };

  // N-316: a template with no slot of ANY kind is compared literally. Gating on
  // constructorSlots alone skipped codeSepIndex / codePartLen slots too, so a
  // stateful artifact carrying only those never matched its honest deployment.
  if (
    !(artifact.constructorSlots?.length) &&
    !(artifact.codeSepIndexSlots?.length) &&
    !(artifact.codePartLenSlots?.length)
  ) return codeHex.startsWith(template) && tailAllowed(codeHex.slice(template.length)) && !missingState;

  // Every OP_0 placeholder the SDK replaces at deploy time is one variable
  // script element: constructor slots AND codeSepIndex slots (the latter bake
  // as OP_1 post-R-010, so comparing them literally rejected every honest
  // deployment of a stateful contract that carries one; Go/Rust/Python match).
  const placeholderOffsets = [
    ...(artifact.constructorSlots ?? []).map((s) => s.byteOffset),
    ...(artifact.codeSepIndexSlots ?? []).map((s) => s.byteOffset),
  ];

  const slots = [...new Set(placeholderOffsets)]
    .sort((a, b) => a - b)
    .map((byteOffset) => ({ byteOffset }));

  // N-051: a `codePartLenSlots` field holds the DEPLOYED code-part length, not
  // the template's placeholder value. It must equal the length of the code
  // part being matched (everything before the state section, inscription
  // envelope included).
  const lenFields = new Set((artifact.codePartLenSlots ?? []).map((s) => s.byteOffset * 2));
  let deployedLen = '';
  for (let i = 0; i < 4; i++) deployedLen += (((codeHex.length / 2) >>> (8 * i)) & 0xff).toString(16).padStart(2, '0');
  const segmentMatches = (tStart: number, tEnd: number, cStart: number): boolean => {
    let t = tStart;
    let c = cStart;
    while (t < tEnd) {
      if (lenFields.has(t)) {
        if (codeHex.slice(c, c + 8) !== deployedLen) return false;
        t += 8;
        c += 8;
        continue;
      }
      if (template[t] !== codeHex[c]) return false;
      t++;
      c++;
    }
    return true;
  };

  let templatePos = 0;
  let codePos = 0;
  // N-318: the element read at each placeholder, keyed by template byte offset.
  const elems = new Map<number, string>();

  for (const slot of slots) {
    const slotHexOffset = slot.byteOffset * 2;
    const segLen = slotHexOffset - templatePos;
    if (codePos + segLen > codeHex.length) return false;
    if (!segmentMatches(templatePos, slotHexOffset, codePos)) return false;
    templatePos = slotHexOffset + 2;
    const elemOffset = codePos + segLen;
    const elem = readScriptElement(codeHex, elemOffset);
    elems.set(slot.byteOffset, codeHex.slice(elemOffset, elemOffset + elem.totalHexChars));
    codePos = elemOffset + elem.totalHexChars;
  }

  if (!(segmentMatches(templatePos, template.length, codePos) &&
    tailAllowed(codeHex.slice(codePos + template.length - templatePos)))) return false;

  // N-318: a codeSepIndex slot is not free. Deploy bakes exactly
  // encodeScriptNumber(codeSepIndex + shift) there (`_resolvedCodeSepSlotValues`),
  // shift = the growth of every constructor slot before codeSepIndex plus that
  // of every earlier codeSep slot before it. The matcher does not know the
  // constructor args, so their growth is taken from the elements actually read.
  const sepSlots = [...(artifact.codeSepIndexSlots ?? [])].sort((a, b) => a.byteOffset - b.byteOffset);
  const resolved: Array<{ byteOffset: number; width: number }> = [];
  for (const slot of sepSlots) {
    let shift = 0;
    for (const cs of artifact.constructorSlots ?? []) {
      if (cs.byteOffset < slot.codeSepIndex) shift += elems.get(cs.byteOffset)!.length / 2 - 1;
    }
    for (const prev of resolved) {
      if (prev.byteOffset < slot.codeSepIndex) shift += prev.width - 1;
    }
    const expected = encodeScriptNumber(BigInt(slot.codeSepIndex + shift));
    if (elems.get(slot.byteOffset) !== expected) return false;
    resolved.push({ byteOffset: slot.byteOffset, width: expected.length / 2 });
  }

  // Deploy writes encodeArg(value) at every slot of a param: a push or a
  // small-integer opcode, the same bytes at every occurrence of the param, and
  // exactly fixedValueByteLength bytes where the artifact declares one.
  const firstElem = new Map<number, string>();
  for (const cs of artifact.constructorSlots ?? []) {
    const el = elems.get(cs.byteOffset)!.toLowerCase();
    if (!isPushOpcode(parseInt(el.slice(0, 2), 16))) return false;
    if (cs.fixedValueByteLength !== undefined && pushedByteLength(el) !== cs.fixedValueByteLength) return false;
    const first = firstElem.get(cs.paramIndex);
    if (first !== undefined && first !== el) return false;
    firstElem.set(cs.paramIndex, el);
  }

  // Checked after the slot walk so a malformed script still raises
  // MalformedScriptError (N-317) rather than reporting a plain mismatch.
  if (missingState) return false;
  return true;
}

/** OP_0, a data push, OP_1NEGATE or OP_1..OP_16: what encodeArg can write. */
function isPushOpcode(opcode: number): boolean {
  return opcode <= 0x4f || (opcode >= 0x51 && opcode <= 0x60);
}

/** Number of bytes a push element (as returned by readScriptElement) leaves on the stack. */
function pushedByteLength(elementHex: string): number {
  const { opcode, dataHex } = readScriptElement(elementHex, 0);
  if (opcode === 0x4f || (opcode >= 0x51 && opcode <= 0x60)) return 1;
  return dataHex.length / 2;
}
