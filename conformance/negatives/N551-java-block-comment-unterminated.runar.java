// F-0016: an unterminated `/*` comment in .runar.java. The comment opened
// after the hash check is never closed, so it runs to end of file and takes
// the checkSig assertThat and every closing brace with it. The Rust tier used
// to scan it silently and accept end of file where `}` is required, compiling
// this to OP_HASH160 <pkh> OP_EQUAL with no signature check (anyone who knows
// the public key could spend). Every tier must refuse: Rust reports
// "unterminated block comment", the Java tier whatever javac reports, and the
// other hand-written Java surfaces the missing `}` at end of file.
package runar.examples.p2pkh;

import runar.lang.SmartContract;
import runar.lang.annotations.Public;
import runar.lang.annotations.Readonly;
import runar.lang.types.Addr;
import runar.lang.types.PubKey;
import runar.lang.types.Sig;

import static runar.lang.Builtins.assertThat;
import static runar.lang.Builtins.checkSig;
import static runar.lang.Builtins.hash160;

class P2PKH extends SmartContract {

    @Readonly Addr pubKeyHash;

    P2PKH(Addr pubKeyHash) {
        super(pubKeyHash);
        this.pubKeyHash = pubKeyHash;
    }

    @Public
    void unlock(Sig sig, PubKey pubKey) {
        assertThat(hash160(pubKey).equals(pubKeyHash)); /* note
        assertThat(checkSig(sig, pubKey));
    }
}
