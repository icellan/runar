// F-0074: LocalSigner derived every address with the mainnet 0x00 P2PKH
// version byte and offered no network option, so a testnet/regtest caller got
// a `1...` address and listed funding UTXOs at the wrong address.
//
// Proves: `new LocalSigner(key, { network })` yields the 0x6f address for
// testnet/regtest, the 0x00 address for mainnet and when no option is given
// (default unchanged), and refuses an unknown network instead of silently
// falling back to mainnet. Both addresses carry the same hash160, checked by
// building the P2PKH script from each.
// Does not prove: testnet (0xEF) WIF decoding (still refused by the [5KL]
// gate, tracked separately), or that the network matches the provider's.
// TESTNET was computed independently (Base58Check(0x6f || 751e76e8...3bd6)).
import { describe, it, expect } from 'vitest';
import { LocalSigner } from '../signers/local.js';
import { buildP2PKHScript } from '../script-utils.js';

const KEY_ONE = '0000000000000000000000000000000000000000000000000000000000000001';
const MAINNET = '1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH';
const TESTNET = 'mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r';
const P2PKH = '76a914751e76e8199196d454941c45d1b3a323f1433bd688ac';

describe('F-0074: LocalSigner network option', () => {
  it('defaults to the mainnet address', async () => {
    expect(await new LocalSigner(KEY_ONE).getAddress()).toBe(MAINNET);
    expect(await new LocalSigner(KEY_ONE, { network: 'mainnet' }).getAddress()).toBe(MAINNET);
  });

  it('derives the 0x6f address for testnet and regtest', async () => {
    expect(await new LocalSigner(KEY_ONE, { network: 'testnet' }).getAddress()).toBe(TESTNET);
    expect(await new LocalSigner(KEY_ONE, { network: 'regtest' }).getAddress()).toBe(TESTNET);
  });

  it('both addresses build the same P2PKH script', () => {
    expect(buildP2PKHScript(MAINNET)).toBe(P2PKH);
    expect(buildP2PKHScript(TESTNET)).toBe(P2PKH);
  });

  it('refuses an unknown network', () => {
    expect(
      () => new LocalSigner(KEY_ONE, { network: 'stn' as unknown as 'mainnet' }),
    ).toThrow(/network/);
  });

  // Revision: malformed-but-plausible inputs must be refused, never silently
  // fall back to mainnet. Only an omitted options object or an omitted
  // `network` field selects the mainnet default.
  it('refuses network: null', () => {
    expect(
      () => new LocalSigner(KEY_ONE, { network: null as unknown as 'mainnet' }),
    ).toThrow(/network/);
  });

  it('refuses a case variant and an empty string', () => {
    expect(
      () => new LocalSigner(KEY_ONE, { network: 'Mainnet' as unknown as 'mainnet' }),
    ).toThrow(/network/);
    expect(
      () => new LocalSigner(KEY_ONE, { network: '' as unknown as 'mainnet' }),
    ).toThrow(/network/);
  });

  it('refuses a non-object options argument', () => {
    type Opts = ConstructorParameters<typeof LocalSigner>[1];
    for (const bad of ['testnet', null, 0, 1, ['testnet'], true]) {
      expect(() => new LocalSigner(KEY_ONE, bad as unknown as Opts)).toThrow(/options/);
    }
  });
});
