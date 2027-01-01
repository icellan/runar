import { StatefulSmartContract, assert, extractVersion } from 'runar-lang';

/** F-0901: as VariantStateless, with the version written to the state. */
export class VariantStateful extends StatefulSmartContract {
  count: bigint;
  seen: bigint;

  constructor(count: bigint, seen: bigint) {
    super(count, seen);
    this.count = count;
    this.seen = seen;
  }

  private note() {
    this.seen = extractVersion(this.txPreimage);
  }

  /** @bindingVariant all */
  public compact() {
    this.count = this.count + 1n;
    this.note();
  }

  public standard() {
    this.count = this.count + 1n;
    this.seen = extractVersion(this.txPreimage);
  }

  /** @bindingVariant all */
  public compactClose(x: bigint) {
    assert(x === this.count);
    assert(extractVersion(this.txPreimage) === 2n);
  }
}
