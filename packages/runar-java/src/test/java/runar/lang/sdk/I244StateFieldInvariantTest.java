package runar.lang.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import org.junit.jupiter.api.Test;
import runar.lang.sdk.RunarArtifact.StateField;

/**
 * #244: the SDK keeps {@code stateFields[].invariant}. Only a literal {@code
 * true} sets it; an absent flag (an older artifact, or a field that may change)
 * reads as false, and so does a malformed one.
 */
class I244StateFieldInvariantTest {
    @Test
    void stateFieldInvariantIsLoaded() {
        RunarArtifact artifact = RunarArtifact.fromJson("""
            {"contractName":"C","script":"51","abi":{"constructor":{"params":[]},"methods":[]},"stateFields":[
              {"name":"keep","type":"bigint","index":0,"ctorParamIndex":0,"invariant":true},
              {"name":"n","type":"bigint","index":1,"ctorParamIndex":1},
              {"name":"bad","type":"bigint","index":2,"ctorParamIndex":2,"invariant":"true"}]}
            """);
        assertEquals(List.of(true, false, false), artifact.stateFields().stream().map(StateField::invariant).toList());
    }
}
