import { StatefulSmartContract, assert, checkSig } from 'runar-lang';
import type { ByteString, PubKey, Sig } from 'runar-lang';

/**
 * F0145StatefulBytes — the contract behind the F-0145 Java deploy-builder
 * vectors (packages/runar-java/src/test/resources/artifacts/
 * f0145-stateful-bytes.*), promoted to an sdk-output fixture.
 *
 * Three mutable state fields of three encodings (num2bin-le8 bigint,
 * pushdata ByteString, raw PubKey tail) after one readonly PubKey. The Java
 * sdk-output driver deploys it through TransactionBuilder.buildDeployTransaction
 * as well as RunarContract.lockingScript(), so a builder that drops the state
 * section (the F-0145 bug: a bare trailing 6a) fails this fixture.
 */
class F0145Bytes extends StatefulSmartContract {
  readonly owner: PubKey;
  count: bigint;
  data: ByteString;
  holder: PubKey;

  constructor(owner: PubKey, count: bigint, data: ByteString, holder: PubKey) {
    super(owner, count, data, holder);
    this.owner = owner;
    this.count = count;
    this.data = data;
    this.holder = holder;
  }

  public update(sig: Sig, newData: ByteString) {
    assert(checkSig(sig, this.owner));
    this.count = this.count + 1n;
    this.data = newData;
  }
}
