import { StatefulSmartContract } from 'runar-lang';

/**
 * HelperBytesProbe -- source for `helper-bytes-probe.anf.json` (F-0202).
 *
 * A shift leaves a number on the stack that may not be minimally encoded, and
 * the bitwise opcodes work on those bytes, not on the value. `n << 8n` with
 * `n = 2` is the single byte 00, so `| 5n` combines two one-byte operands and
 * gives 5. An interpreter that re-encodes the number when it crosses a private
 * helper call sees an empty operand and refuses the call the script accepts.
 *
 * `intoHelper` passes the shifted number as an argument, `outOfHelper` takes it
 * as a return value. No operand is a constant, so nothing here can be folded.
 */
class HelperBytesProbe extends StatefulSmartContract {
  intoHelper: bigint;
  outOfHelper: bigint;

  constructor(intoHelper: bigint, outOfHelper: bigint) {
    super(intoHelper, outOfHelper);
    this.intoHelper = intoHelper;
    this.outOfHelper = outOfHelper;
  }

  private orFive(x: bigint): bigint {
    return x | 5n;
  }

  private shiftByte(x: bigint): bigint {
    return x << 8n;
  }

  public probe(n: bigint) {
    this.intoHelper = this.orFive(n << 8n);
    this.outOfHelper = this.shiftByte(n) | 5n;
  }
}
