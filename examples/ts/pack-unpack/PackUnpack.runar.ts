import { SmartContract, assert, cat, pack, unpack } from 'runar-lang';
import type { ByteString } from 'runar-lang';

/**
 * PackUnpack: `pack` is the minimal script-number encoding, `unpack` its inverse.
 *
 * checkPack rebuilds bytes from a number, the way a covenant rebuilds an output.
 * `n` is an unlock argument, so the spender may push it padded (5 as 0500); the
 * result must still be the minimal 05 (#320).
 */
class PackUnpack extends SmartContract {
  readonly suffix: ByteString;

  constructor(suffix: ByteString) {
    super(suffix);
    this.suffix = suffix;
  }

  public checkPack(n: bigint, expected: ByteString): void {
    assert(cat(pack(n), this.suffix) === expected);
  }

  public checkUnpack(data: ByteString, expected: bigint): void {
    assert(unpack(data) === expected);
  }
}
