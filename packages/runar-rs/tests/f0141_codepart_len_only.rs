// F-0141 (AG-BUG-044): an artifact whose ONLY template slots are
// codePartLenSlots (no constructorSlots, no codeSepIndexSlots) must still get
// its SIZE(_codePart) length pin patched. The SDK used to skip the patch step,
// so it deployed the template placeholder (00000000) and every honest spend
// failed OP_NUMEQUAL OP_VERIFY. No compiler emits this shape today (the defect
// is latent); the fixture is a 9-byte script that is only the pin, so the
// patched value is the script length, 9. TINY_EXPECTED is the Java SDK output
// for the same artifact; every tier asserts the same literal.
// Proves: the guard no longer skips codePartLenSlots-only artifacts.
// Does not prove: on-chain acceptance (see the TS runar-sdk test
// f0141-codepart-len-only-slots.test.ts, which deploys and spends).

use runar_lang::sdk::types::RunarArtifact;
use runar_lang::sdk::RunarContract;

const ARTIFACT_JSON: &str = r#"{"version":"runar-v1.0.0-rc.1","compilerVersion":"1.0.0-rc.1","contractName":"CodePartLenOnly","abi":{"constructor":{"params":[]},"methods":[]},"script":"760400000000819c69","asm":"","buildTimestamp":"2026-12-05T00:00:00.000Z","codePartLenSlots":[{"byteOffset":2}]}"#;
const TINY_EXPECTED: &str = "760409000000819c69";

#[test]
fn f0141_code_part_len_only_artifact_is_patched() {
    let artifact: RunarArtifact = serde_json::from_str(ARTIFACT_JSON).expect("artifact parses");
    let contract = RunarContract::new(artifact, vec![]);
    assert_eq!(contract.get_locking_script(), TINY_EXPECTED);
}
