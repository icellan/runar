package runar.compiler;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import runar.compiler.canonical.Jcs;
import runar.compiler.ir.anf.AnfProgram;

/**
 * Invokes the Lean 4 {@code runarVerify} translation validator for
 * {@code --verify-lean} / {@code --verify-lean-direct}.
 */
final class LeanVerifier {

    private LeanVerifier() {}

    static String verify(AnfProgram anf, String scriptHex,
            boolean disableConstantFolding, boolean direct) {
        Path tmpDir = null;
        try {
            tmpDir = Files.createTempDirectory("runar-java-lean-verify-");
            Path anfPath = tmpDir.resolve("anf.json");
            Path hexPath = tmpDir.resolve("script.hex");
            Files.writeString(anfPath, Jcs.stringify(anf), StandardCharsets.UTF_8);
            Files.writeString(hexPath, scriptHex, StandardCharsets.UTF_8);

            List<String> cmd = new ArrayList<>();
            cmd.add(findRunarVerifyBin());
            if (!disableConstantFolding) {
                cmd.add("--fold");
            }
            if (direct) {
                cmd.add("--require-direct");
            }
            cmd.add("--json");
            cmd.add(anfPath.toString());
            cmd.add(hexPath.toString());

            Process proc = new ProcessBuilder(cmd).start();
            String stdout = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
            String stderr = new String(proc.getErrorStream().readAllBytes(), StandardCharsets.UTF_8).trim();
            int exit = proc.waitFor();
            String lastLine = stdout.isEmpty() ? "" : stdout.substring(stdout.lastIndexOf('\n') + 1).trim();
            if (exit != 0) {
                String msg = !lastLine.isEmpty() ? lastLine : (!stderr.isEmpty() ? stderr : ("exit code " + exit));
                throw new RuntimeException("Lean verification failed: " + msg);
            }
            for (String gate : new String[] { "ok", "byteMatch", "certified", "cleanStack", "minimalData", "fullWrapper", "activePinAligned" }) {
                if (!lastLine.contains("\"" + gate + "\":true") && !lastLine.contains("\"" + gate + "\": true")) {
                    throw new RuntimeException("Lean verification gate failed (" + gate + "): " + lastLine);
                }
            }
            String certObj = extractCertificateJsonObject(lastLine);
            if (certObj == null || !certObj.endsWith("}")) {
                throw new RuntimeException("Lean verifier returned unexpected output: " + lastLine);
            }
            if ((!certObj.contains("\"compilerAxioms\":0") && !certObj.contains("\"compilerAxioms\": 0"))
                || (!certObj.contains("\"nativeDecideInTCB\":false") && !certObj.contains("\"nativeDecideInTCB\": false"))) {
                throw new RuntimeException("Lean verification trust-base failure: " + certObj);
            }
            String sha = sha256HexOfScriptHex(scriptHex);
            if (certObj.contains("\"scriptSha256\"")) {
                return certObj;
            }
            return certObj.substring(0, certObj.length() - 1) + ",\"scriptSha256\":\"" + sha + "\"}";
        } catch (IOException e) {
            throw new RuntimeException("Lean verification failed to execute runarVerify: " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new RuntimeException("Lean verification interrupted", e);
        } finally {
            if (tmpDir != null) {
                try {
                    Files.deleteIfExists(tmpDir.resolve("anf.json"));
                    Files.deleteIfExists(tmpDir.resolve("script.hex"));
                    Files.deleteIfExists(tmpDir);
                } catch (IOException ignored) {
                    // best effort
                }
            }
        }
    }

    private static String findRunarVerifyBin() {
        String envBin = System.getenv("RUNAR_VERIFY_BIN");
        if (envBin != null && !envBin.isBlank()) {
            return envBin.trim();
        }
        Path dir = Path.of("").toAbsolutePath();
        while (dir != null) {
            Path candidate = dir.resolve("runar-verification/.lake/build/bin/runarVerify");
            if (Files.isExecutable(candidate)) {
                return candidate.toString();
            }
            dir = dir.getParent();
        }
        return "runarVerify";
    }

    private static String sha256HexOfScriptHex(String scriptHex) {
        String clean = scriptHex == null ? "" : scriptHex.trim();
        if ((clean.length() & 1) != 0) {
            throw new IllegalStateException("odd-length script hex");
        }
        byte[] bytes = new byte[clean.length() / 2];
        for (int i = 0; i < bytes.length; i++) {
            int hi = Character.digit(clean.charAt(i * 2), 16);
            int lo = Character.digit(clean.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalStateException("invalid script hex");
            }
            bytes[i] = (byte) ((hi << 4) | lo);
        }
        try {
            byte[] digest = java.security.MessageDigest.getInstance("SHA-256").digest(bytes);
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte x : digest) {
                sb.append(String.format("%02x", x & 0xff));
            }
            return sb.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String extractCertificateJsonObject(String json) {
        String key = "\"certificate\"";
        int idx = json.indexOf(key);
        if (idx < 0) {
            return null;
        }
        int brace = json.indexOf('{', idx + key.length());
        if (brace < 0) {
            return null;
        }
        int depth = 0;
        boolean inStr = false;
        boolean esc = false;
        for (int i = brace; i < json.length(); i++) {
            char c = json.charAt(i);
            if (inStr) {
                if (esc) {
                    esc = false;
                } else if (c == '\\') {
                    esc = true;
                } else if (c == '"') {
                    inStr = false;
                }
            } else {
                if (c == '"') {
                    inStr = true;
                } else if (c == '{') {
                    depth++;
                } else if (c == '}') {
                    depth--;
                    if (depth == 0) {
                        return json.substring(brace, i + 1);
                    }
                }
            }
        }
        return null;
    }
}
