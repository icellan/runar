# Script 21 — Blackjack Webapp

A blackjack demo that uses Bitcoin SV smart contracts (compiled with Rúnar) to settle bets. Each round deploys a `BlackjackBet` contract on-chain, an oracle (Rabin signature) attests to outcomes, and a deck commitment lets the revealed deck be checked against a hash published before dealing. It is a commit-reveal demo with a house-operated oracle: read the [Trust model](#trust-model) before treating it as anything more.

> **Test networks only. Never use mainnet coins.** All keys live in the memory of the server process and are written nowhere. When the server stops or restarts, the keys are lost, and the coins in open `BlackjackBet` contracts and in the house and player wallets can never be spent.

## Prerequisites

- **Docker** — pulls `bitcoinsv/bitcoin-sv:latest` from Docker Hub
- **Go 1.26+**
- The Rúnar Go compiler (resolved via `go.work` / `replace` directive in `go.mod`)

## 1. Start the regtest node

```bash
./regtest.sh start
```

This will:
- Pull `bitcoinsv/bitcoin-sv:latest` from Docker Hub (on first run)
- Create a `regtest/n1` directory with a `bitcoin.conf` for regtest mode
- Start a `bitcoin-sv-regtest` Docker container with the data volume mounted at `/data`, exposing RPC on port `18332`

The settle spends need the Chronicle rules, so `regtest.sh` sets `chronicleactivationheight=1` when it creates `bitcoin.conf`. It does not change an existing file. If `regtest/n1/bitcoin.conf` was written by an older version, `start` prints a warning. In that case stop the node, delete `regtest/n1` (this deletes the regtest chain), and start again.

You can interact with the node directly:

```bash
./regtest.sh getblockcount
./regtest.sh generate 10
```

To stop the node:

```bash
./regtest.sh stop
```

## 2. Build the webapp

```bash
go build -o script21 .
```

## 3. Run

```bash
./script21
```

The webapp starts on port `8081` by default. Open http://localhost:8081 in a browser.

To use a different port:

```bash
PORT=9090 ./script21
```

### Environment variables

| Variable   | Default                    | Description              |
|------------|----------------------------|--------------------------|
| `PORT`     | `8081`                     | HTTP listen port         |
| `RPC_URL`  | `http://localhost:18332`   | Bitcoin node RPC URL     |
| `RPC_USER` | `bitcoin`                  | RPC username             |
| `RPC_PASS` | `bitcoin`                  | RPC password             |

## How it works

1. **New Game** — Creates house and player wallets, funds them from the regtest faucet
2. **Deal** — Shuffles a deck on the server, publishes the SHA-256 hash of `salt|deck` in an OP_RETURN output, deploys a `BlackjackBet` smart contract per player
3. **Player Turns** — Hit or stand
4. **Dealer Turn** — Dealer draws to 17, outcomes are determined, contracts are settled on-chain with Rabin oracle signatures, through the `runar-go` deployment SDK
5. **Audit** — The app returns the audit JSON (deck order, salt, hands, transaction IDs, Rabin signatures) as a download (`/api/audit`). The VERIFY button checks that the revealed deck and salt hash to the commitment published before dealing.

## Known limitations

- **Settlement has not been tried on a live node.** The four settle spends pass the contract script in the go-sdk interpreter with the Chronicle rules on. No round has been played against a node since that fix.
- **No miner fee.** The transactions the app builds pay no fee, so a node whose policy requires one refuses them or does not mine them.
- **A deal that fails partway has no recovery.** If a seat fails to deploy after earlier seats succeeded, or every seat deploys and the block the app mines afterwards fails (one player is enough), the round stays in the `ready` phase. Deal, Dealer, New Round and New Game are all refused, and the app cannot settle or refund them, so the contracts already deployed stay unspent.
- **A failed settlement cannot be retried.** If oracle signing or a settlement broadcast fails, the failure is written to the game log and the round still moves to `settlement`. The Dealer action is refused from there, and New Round and New Game are refused while a contract is unsettled.

## Trust model

Everything below runs in one server process on a regtest node, so this is a demo of the contract mechanics, not a game a player can rely on against the house.

- **Keys.** `/api/new-game` creates the house key, every player's private key, and the oracle's Rabin key pair (two 1024-bit primes, so a modulus of about 2048 bits) in the same server process. No other party holds a key.
- **Shuffle.** The server shuffles with `crypto/rand`. There is no input from the player, so the player can neither influence nor check the shuffle.
- **Commitment.** Before dealing, the house publishes SHA-256 of `salt|deck` in an OP_RETURN output (a transaction the house builds and signs). That lets the revealed deck be checked against a hash that was published first, and it shows the dealt cards follow the committed order. It does not prove the shuffle was fair: the same server chose the deck.
- **What is on-chain.** Two OP_RETURN transactions, both authored by the house: the commitment hash before dealing, and, after settlement, the same audit JSON that `/api/audit` returns (deck order, salt, hands, txids, Rabin signatures), recorded as `auditTxid`. The audit transaction is best effort: it is sent only if the house still has a spendable output and the broadcast succeeds. The game state carries `auditStatus` (`published`, `failed`, or `unknown` when the node's answer to the broadcast was lost), and anything but `published` is written to the game log. There is no retry. Both are house-authored data, not independent evidence; the audit one is written after the round is over, so only the commitment can constrain the deck.
- **Settlement.** `BlackjackBet` requires the oracle's Rabin signature over (outcome, threshold, nonce) plus a signature from the player (`settleBlackjack`, `settleWin`) or from the house (`settleLoss`). It does not check the cards or the gameplay. Because the server runs the oracle and holds the house key, it can produce a valid `settleLoss` for any round and take the stake. See the replay note at the top of `BlackjackBet.runar.ts` for the oracle message's limited domain separation.
- **Verification.** VERIFY reads the audit data (`/api/audit`) and the commit transaction (`/api/tx`, a proxy to the node RPC) from that same server. It is a consistency check made through the party being checked, not an independent check. To check independently, fetch the commit transaction from your own node.

Making this fair for a player would take a shuffle that mixes in player-supplied randomness and an oracle key the house does not control. Neither is implemented here.
