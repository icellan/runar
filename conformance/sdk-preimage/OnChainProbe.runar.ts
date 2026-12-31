import {
  StatefulSmartContract, assert, checkSig, extractAmount, extractHashPrevouts, extractHashSequence,
  extractInputIndex, extractLocktime, extractOutpoint, extractOutputHash, extractOutputs, extractScriptCode,
  extractSequence, extractSigHashType, extractVersion, len,
} from 'runar-lang';
import type { ByteString, FixedArray, PubKey, Sha256, Sig } from 'runar-lang';

/** Stateful methods for the on-chain mode of the SDK interpreters (F-0227). */
export class OnChainProbe extends StatefulSmartContract {
  tag: ByteString;
  count: bigint;
  flag: boolean;
  grid: FixedArray<bigint, 2> = [7n, 8n];
  readonly owner: PubKey;

  constructor(tag: ByteString, count: bigint, flag: boolean, owner: PubKey) {
    super(tag, count, flag, owner);
    this.tag = tag;
    this.count = count;
    this.flag = flag;
    this.owner = owner;
  }

  // Has a continuation, so the interpreter cannot check hashOutputs.
  public bump() {
    this.count = this.count + 1n;
  }

  // Reads no state: only the comparison with the preimage can refuse a wrong one.
  public close(x: bigint) {
    assert(x === 5n);
  }

  public closeSigned(sig: Sig) {
    assert(this.count === 5n);
    assert(checkSig(sig, this.owner));
  }

  // The helper reads this.txPreimage, which is not a property.
  private spentAmount(): bigint {
    return extractAmount(this.txPreimage);
  }

  public closeByHelper(amount: bigint) {
    assert(this.spentAmount() === amount);
  }

  // On chain the parameter and the state value of the same name are two values.
  public closeSum(count: bigint) {
    assert(this.count + count === 12n);
  }

  public fields(
    version: bigint, hashPrevouts: Sha256, hashSequence: Sha256, outpoint: ByteString, vout: bigint,
    scriptCodeLength: bigint, amount: bigint, sequence: bigint, hashOutputs: Sha256, locktime: bigint,
    sigHashType: bigint,
  ) {
    assert(extractVersion(this.txPreimage) === version);
    assert(extractHashPrevouts(this.txPreimage) === hashPrevouts);
    assert(extractHashSequence(this.txPreimage) === hashSequence);
    assert(extractOutpoint(this.txPreimage) === outpoint);
    assert(extractInputIndex(this.txPreimage) === vout);
    assert(len(extractScriptCode(this.txPreimage)) === scriptCodeLength);
    assert(extractAmount(this.txPreimage) === amount);
    assert(extractSequence(this.txPreimage) !== 0xffffffffn);
    assert(extractSequence(this.txPreimage) === sequence);
    assert(extractOutputHash(this.txPreimage) === hashOutputs);
    assert(extractOutputs(this.txPreimage) === hashOutputs);
    assert(extractLocktime(this.txPreimage) === locktime);
    assert(extractSigHashType(this.txPreimage) === sigHashType);
  }
}
