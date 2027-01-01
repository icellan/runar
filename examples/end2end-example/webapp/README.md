# PriceBet web app

A two-player price bet played against a BSV regtest node, plus a playground
that compiles PriceBet in any of the nine source formats. It is a local demo:
it has no authentication and listens on every interface, so do not expose it.

## Run

A regtest node has to be reachable. The blackjack app's script starts one in
Docker on port 18332:

```bash
../webapp-blackjack/regtest.sh start
go run .
```

Then open http://localhost:8080.

## Environment

| Variable   | Default                  |
| ---------- | ------------------------ |
| `PORT`     | `8080`                   |
| `RPC_URL`  | `http://localhost:18332` |
| `RPC_USER` | `bitcoin`                |
| `RPC_PASS` | `bitcoin`                |

## Where the files come from

The UI in `static/` is built into the binary. The contract sources are not:
they are read from the sibling directories (`../ts`, `../go`, ...) at the path
this package had when it was built. A binary moved away from the source tree
serves the UI but cannot load templates or deploy.

## Playground limits

Each compile runs in a child process that is killed after 10 seconds and has a
1 GiB memory budget (checked every 100 ms). Two compiles run at once, one per
client address. A slot stays taken until the response has been written (at most
30 seconds). Behind a reverse proxy all visitors share one address.

The limits are not a defence against a determined client. Two addresses (for
example `127.0.0.1` and `::1`, or two from one IPv6 prefix) can hold both slots
for as long as they keep sending.
