import { UnsafeSmartContract, asm, assert, checkPreimage } from 'runar-lang';
import type { ByteString, SigHashPreimage } from 'runar-lang';

/** Methods with something the on-chain mode of the SDK interpreters cannot follow. */
export class OnChainAsm extends UnsafeSmartContract {
  readonly limit: bigint;

  constructor(limit: bigint) {
    super(limit);
    this.limit = limit;
  }

  // generate.ts edits its ANF: a second check of cat(head, tail) under the name of the checked argument.
  public rebound(head: ByteString, tail: ByteString, preimage: SigHashPreimage) {
    assert(checkPreimage(preimage));
    assert(head !== tail);
    assert(this.limit === 5n);
  }

  // OP_1 OP_VERIFY. An interpreter cannot tell it from a check that fails.
  public opaque(preimage: SigHashPreimage) {
    assert(checkPreimage(preimage));
    asm({ body: '5169', in_arity: 0, out_arity: 0 });
    assert(this.limit === 5n);
  }
}
