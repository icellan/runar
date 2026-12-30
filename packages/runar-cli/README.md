# runar-cli

**Command-line tool for compiling, testing, deploying, and managing Rúnar smart contracts.**

The CLI wraps the compiler, test runner, and SDK into a single `runar` command for everyday development workflow.

---

## Installation

```bash
# Global install
pnpm add -g runar-cli

# Or use via npx
npx runar-cli compile MyContract.runar.ts
```

---

## Commands

### `runar init [name]`

Scaffold a new Rúnar project. Refuses a directory that is not empty.

```bash
runar init my-contract
```

### `runar compile <files...>`

Compile one or more contract files to Bitcoin Script.

```bash
# Compile a single file
runar compile contracts/P2PKH.runar.ts

# Compile multiple files
runar compile contracts/*.runar.ts

# Output to a specific directory
runar compile contracts/P2PKH.runar.ts -o ./out

# Include IR in artifact
runar compile contracts/P2PKH.runar.ts --ir

# Print ASM to stdout
runar compile contracts/P2PKH.runar.ts --asm
```

**Options:**

| Flag | Description | Default |
|---|---|---|
| `-o, --output <dir>` | Output directory for artifacts | `./artifacts` |
| `--ir` | Include ANF IR in the artifact | off |
| `--asm` | Print ASM to stdout | off |

### `runar test [pattern]`

Run contract tests.

```bash
# Run all tests
runar test

# Run tests matching a pattern
runar test P2PKH
```

### `runar codegen <files...>`

Generate typed wrapper classes from compiled artifacts.

```bash
# Generate TypeScript wrappers from all artifacts
runar codegen artifacts/*.json -o src/generated/

# Generate from a single artifact
runar codegen artifacts/MyContract.json -o src/generated/
```

**Options:**

| Flag | Description | Default |
|---|---|---|
| `-o, --output <dir>` | Output directory for generated code | same directory as the artifact |
| `--lang <lang>` | Target language: `ts`, `go`, `rust`, `python` or `zig` | `ts` |

Generated wrappers provide typed methods, hide auto-computed params (`Sig`, `SigHashPreimage`), and distinguish terminal from state-mutating methods. See [Code Generation](../../docs/api-reference.md#code-generation) for details.

### `runar deploy <artifact>`

Deploy a compiled contract to the BSV network.

```bash
runar deploy ./artifacts/P2PKH.json \
  --network testnet \
  --key cRkL4...
```

**Options:**

| Flag | Description | Default |
|---|---|---|
| `--network <net>` | `mainnet` or `testnet` | (required) |
| `--key <wif>` | WIF-encoded private key for signing | (required) |
| `--satoshis <n>` | Satoshis to lock in the contract UTXO | `10000` |

### `runar verify <txid>`

Verify a deployed contract by fetching the transaction and checking the locking script against the artifact.

The constructor args, the state (stateful contracts) and any inscription are read from the on-chain script, the locking script is rebuilt from the artifact with those values, and the whole script must match byte for byte (exit code 1 otherwise). The values are printed; check that they are the ones you expect.

```bash
runar verify abc123def456... --artifact ./artifacts/P2PKH.json --network testnet
```

**Options:**

| Flag | Description |
|---|---|
| `--artifact <path>` | Path to the compiled artifact for comparison (required) |
| `--network <net>` | Network to query (required) |

---

## Example Workflow

```bash
# 1. Create a new project
runar init my-token

# 2. Compile
runar compile contracts/MyToken.runar.ts --ir

# 3. Run tests
runar test

# 4. Deploy to testnet
runar deploy ./artifacts/MyToken.json \
  --network testnet \
  --key cRkL4...

# 5. Verify the deployment
runar verify <txid> --artifact ./artifacts/MyToken.json --network testnet
```
