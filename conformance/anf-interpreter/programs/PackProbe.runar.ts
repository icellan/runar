import { StatefulSmartContract, pack, unpack } from 'runar-lang';
import type { ByteString } from 'runar-lang';

/**
 * PackProbe -- source for `pack-probe.anf.json` (#320).
 *
 * pack(n) is the MINIMAL encoding of n. OP_LSHIFT keeps its operand's width, so
 * `2n << 8n` leaves the single byte 00 on the stack: the number 0, not minimally
 * encoded. pack must turn that into the empty string. When pack compiled to no
 * opcodes the script wrote 00 into the state instead.
 *
 * Both results go straight into state fields, so every tier's driver has to
 * reproduce them and the script oracle checks them against a real spend.
 */
class PackProbe extends StatefulSmartContract {
  packed: ByteString;
  n: bigint;

  constructor(packed: ByteString, n: bigint) {
    super(packed, n);
    this.packed = packed;
    this.n = n;
  }

  public probe(a: bigint, shift: bigint, b: ByteString) {
    this.packed = pack(a << shift);
    this.n = unpack(b);
  }
}
