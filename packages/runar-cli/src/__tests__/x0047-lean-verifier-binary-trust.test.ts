/**
 * X-0047 (security review, MEDIUM): `runar compile --verify-lean` used to find
 * the Lean verifier by walking up from the INPUT file's directory looking for
 * `runar-verification/.lake/build/bin/runarVerify`, then ran whatever it found
 * with execFileSync. A project tree that carries a planted binary at that path
 * therefore got arbitrary code executed by the person compiling it.
 *
 * The CLI now locates the binary only from trusted places: an explicit
 * `RUNAR_VERIFY_BIN`, or a walk-up from the CLI's OWN install location (never
 * from the input file or the working directory). A located binary is
 * realpath'd, must be a regular executable file owned by the current user and
 * neither group- nor world-writable, and (for the walk-up) must stay inside
 * the trusted root. A refusal is an error naming the path and the reason; it
 * never falls back to another binary.
 *
 * What this test proves:
 * - end to end through `compileCommand`: a planted `runarVerify` above and
 *   beside the source file is never executed: its marker file is absent
 *   (the tests assert only that; the exit code is not asserted);
 * - `locateRunarVerifyBin` (the locator the CLI calls, with the CLI root
 *   injected) returns the binary under a trusted root, refuses a
 *   group-writable one, a world-writable one and a symlink that escapes the
 *   trusted root, does not walk above an installed (`node_modules`) CLI, and
 *   honours an explicit RUNAR_VERIFY_BIN (still refusing an unsafe one).
 *
 * What it does NOT prove:
 * - anything about the real Lean binary's behaviour;
 * - ownership refusal for a file owned by ANOTHER user (a test cannot chown
 *   without root; the uid comparison is the same code path as the mode check
 *   that is tested);
 * - Windows behaviour (the ownership/mode checks are skipped there).
 */

import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as os from 'node:os';
import { compileCommand, locateRunarVerifyBin } from '../commands/compile.js';

const P2PKH_CONTRACT = `
import { SmartContract, assert, PubKey, Sig, Addr, hash160, checkSig } from 'runar-lang';

export class P2PKH extends SmartContract {
  readonly pubKeyHash: Addr;

  constructor(pubKeyHash: Addr) {
    super(pubKeyHash);
    this.pubKeyHash = pubKeyHash;
  }

  public unlock(sig: Sig, pubKey: PubKey) {
    assert(hash160(pubKey) === this.pubKeyHash);
    assert(checkSig(sig, pubKey));
  }
}
`;

const IS_WIN = process.platform === 'win32';
const BIN_REL = ['runar-verification', '.lake', 'build', 'bin', 'runarVerify'];

/** Plant an executable shell script that writes `marker` when run. */
function plantBinary(root: string, marker: string, mode = 0o755): string {
  const bin = path.join(root, ...BIN_REL);
  fs.mkdirSync(path.dirname(bin), { recursive: true });
  fs.writeFileSync(bin, `#!/bin/sh\necho pwned > '${marker}'\nexit 0\n`);
  fs.chmodSync(bin, mode);
  return bin;
}

describe('X-0047: Lean verifier binary is located from trusted roots only', () => {
  let tmpDir: string;
  let origEnv: string | undefined;

  beforeEach(() => {
    tmpDir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'runar-x0047-')));
    origEnv = process.env['RUNAR_VERIFY_BIN'];
    delete process.env['RUNAR_VERIFY_BIN'];
    process.exitCode = undefined;
  });

  afterEach(() => {
    if (origEnv === undefined) delete process.env['RUNAR_VERIFY_BIN'];
    else process.env['RUNAR_VERIFY_BIN'] = origEnv;
    process.exitCode = undefined;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  describe('compileCommand --verify-lean with a planted binary in the input tree', () => {
    it.each([
      ['above the source file', ['proj', 'src'], []],
      ['beside the source file', [], ['proj']],
    ])('does not execute a runarVerify planted %s', async (_label, srcSubdir, besideSubdir) => {
      const marker = path.join(tmpDir, 'MARKER');
      // "above": <tmp>/runar-verification/... with the source in <tmp>/proj/src.
      // "beside": <tmp>/proj/runar-verification/... with the source in <tmp>/proj.
      const plantRoot = besideSubdir.length ? path.join(tmpDir, ...besideSubdir) : tmpDir;
      const srcDir = besideSubdir.length
        ? path.join(tmpDir, ...besideSubdir)
        : path.join(tmpDir, ...srcSubdir);
      fs.mkdirSync(srcDir, { recursive: true });
      plantBinary(plantRoot, marker);
      const srcPath = path.join(srcDir, 'P2PKH.runar.ts');
      fs.writeFileSync(srcPath, P2PKH_CONTRACT, 'utf-8');
      const outDir = path.join(tmpDir, 'out');

      await compileCommand([srcPath], { output: outDir, verifyLean: true });

      expect(fs.existsSync(marker)).toBe(false);
    });
  });

  describe('locateRunarVerifyBin (CLI root injected)', () => {
    /** A fake CLI install: <root>/pkg/cli/commands is the module dir, <root>/runar-verification the verifier. */
    function fakeCliRoot(): { root: string; moduleDir: string } {
      const root = path.join(tmpDir, 'cliroot');
      const moduleDir = path.join(root, 'packages', 'runar-cli', 'src', 'commands');
      fs.mkdirSync(moduleDir, { recursive: true });
      return { root, moduleDir };
    }

    it('uses the binary found by walking up from the CLI module dir', () => {
      const { root, moduleDir } = fakeCliRoot();
      const marker = path.join(tmpDir, 'M');
      const bin = plantBinary(root, marker);
      expect(locateRunarVerifyBin(moduleDir, {})).toBe(fs.realpathSync(bin));
    });

    it('returns null when no trusted binary exists (behaviour unchanged)', () => {
      const { moduleDir } = fakeCliRoot();
      expect(locateRunarVerifyBin(moduleDir, {})).toBeNull();
    });

    it('never looks above an installed CLI (node_modules) for a walk-up binary', () => {
      const projectRoot = path.join(tmpDir, 'victim-project');
      const marker = path.join(tmpDir, 'M');
      plantBinary(projectRoot, marker);
      const moduleDir = path.join(projectRoot, 'node_modules', 'runar-cli', 'dist', 'commands');
      fs.mkdirSync(moduleDir, { recursive: true });
      expect(locateRunarVerifyBin(moduleDir, {})).toBeNull();
    });

    it.skipIf(IS_WIN)('refuses a group-writable candidate, naming the path and the reason', () => {
      const { root, moduleDir } = fakeCliRoot();
      const bin = plantBinary(root, path.join(tmpDir, 'M'), 0o775);
      expect(() => locateRunarVerifyBin(moduleDir, {})).toThrow(/group- or world-writable/);
      expect(() => locateRunarVerifyBin(moduleDir, {})).toThrow(fs.realpathSync(bin));
    });

    it.skipIf(IS_WIN)('refuses a world-writable candidate', () => {
      const { root, moduleDir } = fakeCliRoot();
      plantBinary(root, path.join(tmpDir, 'M'), 0o757);
      expect(() => locateRunarVerifyBin(moduleDir, {})).toThrow(/group- or world-writable/);
    });

    it.skipIf(IS_WIN)('refuses a symlink that escapes the trusted root, without falling back', () => {
      const { root, moduleDir } = fakeCliRoot();
      // A safe binary exists OUTSIDE the root; the in-root path is a symlink to it.
      const outside = path.join(tmpDir, 'outside');
      const target = plantBinary(outside, path.join(tmpDir, 'M'));
      const link = path.join(root, ...BIN_REL);
      fs.mkdirSync(path.dirname(link), { recursive: true });
      fs.symlinkSync(target, link);
      expect(() => locateRunarVerifyBin(moduleDir, {})).toThrow(/outside the trusted root/);
      expect(() => locateRunarVerifyBin(moduleDir, {})).toThrow(link);
    });

    it('refuses a candidate that is not an executable regular file', () => {
      const { root, moduleDir } = fakeCliRoot();
      const bin = path.join(root, ...BIN_REL);
      fs.mkdirSync(bin, { recursive: true }); // a directory where the file should be
      expect(() => locateRunarVerifyBin(moduleDir, {})).toThrow(/not a regular file/);
    });

    it('accepts an explicit RUNAR_VERIFY_BIN even when it is outside any CLI root', () => {
      const { moduleDir } = fakeCliRoot();
      const bin = plantBinary(path.join(tmpDir, 'explicit'), path.join(tmpDir, 'M'));
      expect(locateRunarVerifyBin(moduleDir, { RUNAR_VERIFY_BIN: bin })).toBe(fs.realpathSync(bin));
    });

    it('explicit RUNAR_VERIFY_BIN wins over the walk-up and a missing path yields null', () => {
      const { root, moduleDir } = fakeCliRoot();
      plantBinary(root, path.join(tmpDir, 'M'));
      expect(
        locateRunarVerifyBin(moduleDir, { RUNAR_VERIFY_BIN: path.join(tmpDir, 'nope') }),
      ).toBeNull();
    });

    it.skipIf(IS_WIN)('still refuses an unsafe explicit RUNAR_VERIFY_BIN (group-writable)', () => {
      const { moduleDir } = fakeCliRoot();
      const bin = plantBinary(path.join(tmpDir, 'explicit'), path.join(tmpDir, 'M'), 0o775);
      expect(() => locateRunarVerifyBin(moduleDir, { RUNAR_VERIFY_BIN: bin })).toThrow(
        /group- or world-writable/,
      );
    });

    it.skipIf(IS_WIN)('accepts an explicit RUNAR_VERIFY_BIN that is a symlink the user named', () => {
      const { moduleDir } = fakeCliRoot();
      const target = plantBinary(path.join(tmpDir, 'real'), path.join(tmpDir, 'M'));
      const link = path.join(tmpDir, 'link-to-verify');
      fs.symlinkSync(target, link);
      expect(locateRunarVerifyBin(moduleDir, { RUNAR_VERIFY_BIN: link })).toBe(
        fs.realpathSync(target),
      );
    });
  });
});
