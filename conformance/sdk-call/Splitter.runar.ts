import { StatefulSmartContract } from 'runar-lang';

/**
 * Fixture of the F-0448 cross-SDK call vector (`outputs-then-call.json`).
 * `split` emits two continuations, so the caller names their states in
 * `CallOptions.outputs`; the SDK tracks the first one. `inc` then writes the
 * successor of the state the SDK tracks, and the covenant checks it.
 */
class Splitter extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  public split() {
    this.addOutput(1000n, this.count + 1n);
    this.addOutput(1000n, this.count + 100n);
  }

  public inc() {
    this.count = this.count + 1n;
  }
}
