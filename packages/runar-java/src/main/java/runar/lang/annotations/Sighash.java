package runar.lang.annotations;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Declares the BIP-143 sighash mode a {@link Public} method's covenant (and
 * the preimage the SDK builds for it) commits to — the native Java spelling of
 * the {@code @sighash} directive (N-093; {@code .runar.ts} spells it as a
 * {@code /** @sighash FLAGS *&#47;} comment).
 *
 * <p>{@link #value()} is a {@code |}-separated flag list from {@code ALL},
 * {@code NONE}, {@code SINGLE}, {@code FORKID}, {@code ANYONECANPAY}: exactly
 * one base type ({@code ALL}/{@code NONE}/{@code SINGLE}), {@code FORKID}
 * mandatory, e.g. {@code @Sighash("SINGLE|FORKID")}. Without the annotation a
 * public method commits to {@code ALL|FORKID}, with one exception (D25): in a
 * stateful contract whose continuation methods are all mutate-only (they read
 * nothing {@code SINGLE} zeroes or redefines), those methods default to
 * {@code SINGLE|FORKID}, which commits only to the output at the input's own
 * index, and an explicit pure {@code ALL|FORKID} on them is refused
 * ({@code ALL|ANYONECANPAY|FORKID} becomes {@code SINGLE|ANYONECANPAY|FORKID}).
 * The compiler refuses the annotation on a non-public method, on the
 * constructor and on a field, and refuses a malformed flag list, rather than
 * falling back to the default.
 */
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.METHOD)
public @interface Sighash {
    /** The flag list, e.g. {@code "SINGLE|FORKID"}. */
    String value();
}
