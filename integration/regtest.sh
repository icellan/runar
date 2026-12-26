#!/bin/bash
# regtest.sh — manage one or more bitcoin-sv regtest containers.
#
# Backward-compatible single-instance mode (no INSTANCE arg):
#   ./regtest.sh start        # start container "runar-integration-regtest" on 18332/18333/28332
#   ./regtest.sh stop
#   ./regtest.sh clean
#
# Multi-instance mode (Win 6 — parallel-per-language regtest):
#   ./regtest.sh start <name>            # auto-allocate ports based on a hash of <name>
#   ./regtest.sh start <name> <rpcport> <p2pport> <zmqport>
#   ./regtest.sh stop <name>
#   ./regtest.sh clean <name>
#
# Each instance gets its own data dir under regtest-data/<name>/ and its own
# Docker container named "runar-integration-regtest-<name>".

DEFAULT_NAME="default"
DEFAULT_RPC=18332
DEFAULT_P2P=18333
DEFAULT_ZMQ=28332

if [ "$1" == "" ]; then
  echo "Usage: ./regtest.sh start|stop|clean [<name> [<rpcport> <p2pport> <zmqport>]]"
  exit 1
fi

CMD="$1"
INSTANCE="${2:-}"

# F-0778: INSTANCE becomes a directory name under regtest-data/ and is handed
# to `rm -rf` by `clean`, so `..` or `../..` would delete integration/ or the
# repo root. Accept only a plain name: no separators, no dot segments.
if [ -n "$INSTANCE" ] && ! [[ "$INSTANCE" =~ ^[A-Za-z0-9_-]+$ ]]; then
  echo "regtest.sh: invalid instance name '$INSTANCE' (allowed: letters, digits, '_' and '-')" >&2
  exit 1
fi

if [ -z "$INSTANCE" ]; then
  CONTAINER_NAME="runar-integration-regtest"
  DATA_SUBDIR="n1"
  RPC_PORT=$DEFAULT_RPC
  P2P_PORT=$DEFAULT_P2P
  ZMQ_PORT=$DEFAULT_ZMQ
else
  CONTAINER_NAME="runar-integration-regtest-$INSTANCE"
  DATA_SUBDIR="$INSTANCE"
  if [ -n "$3" ] && [ -n "$4" ] && [ -n "$5" ]; then
    RPC_PORT=$3
    P2P_PORT=$4
    ZMQ_PORT=$5
  else
    # Deterministic port allocation: take a 16-bit hash of the instance name
    # and offset from 19000. Keeps each language on a stable port across runs.
    HASH=$(printf '%s' "$INSTANCE" | cksum | awk '{print $1 % 800}')
    RPC_PORT=$((19000 + HASH))
    P2P_PORT=$((20000 + HASH))
    ZMQ_PORT=$((28500 + HASH))
  fi
fi

if [ "$CMD" == "stop" ]; then
  docker exec $CONTAINER_NAME bitcoin-cli -conf=/data/bitcoin.conf stop 2>/dev/null
  docker rm -f $CONTAINER_NAME 2>/dev/null
  exit 0
fi

if [ "$CMD" == "clean" ]; then
  docker rm -f $CONTAINER_NAME 2>/dev/null
  DIR="$(cd "$(dirname "$0")" && pwd)"
  rm -rf "$DIR/regtest-data/$DATA_SUBDIR"
  echo "Cleaned regtest data for $CONTAINER_NAME ($DATA_SUBDIR)."
  exit 0
fi

if [ "$CMD" == "start" ]; then
  DIR="$(cd "$(dirname "$0")" && pwd)"

  mkdir -p $DIR/regtest-data/$DATA_SUBDIR

  # Rewritten on every start (GK-BUG-002): a conf left over from an older
  # version of this script, or placed by hand, must not decide how the node
  # runs. rpcbind/rpcallowip stay open INSIDE the container because Docker's
  # port forwarding arrives from the bridge network; exposure is limited on the
  # host side instead, by publishing on 127.0.0.1 only (docker run below).
  echo "Writing bitcoin.conf for $CONTAINER_NAME (rpc=$RPC_PORT)..."
  cat << EOL > $DIR/regtest-data/$DATA_SUBDIR/bitcoin.conf
port=$P2P_PORT
rpcbind=0.0.0.0
rpcport=$RPC_PORT
rpcuser=${RPC_USER:-bitcoin}
rpcpassword=${RPC_PASS:-bitcoin}
rpcallowip=0.0.0.0/0
dnsseed=0
listenonion=0
listen=1
server=1
rest=1
regtest=1
debug=1
usecashaddr=0
txindex=1
excessiveblocksize=1000000000
maxstackmemoryusageconsensus=100000000
maxscriptsizepolicy=0
maxscriptnumlengthpolicy=0
maxstackmemoryusagepolicy=100000000
maxtxsizepolicy=0
genesisactivationheight=1
chronicleactivationheight=1
minminingtxfee=0.00000001
# Oracle hardening (issues #40/#42/#44): enforce post-Genesis script-verify
# standardness at mempool acceptance, so sendrawtransaction applies the script
# verification flags mainnet broadcasters apply — CLEANSTACK, NULLFAIL,
# NULLDUMMY, minimal-push. This does NOT mirror mainnet SIZE policy: the
# script-size, script-number and tx-size limits above are set to 0 (unlimited). bitcoin-sv defaults acceptnonstdtxn to TRUE on regtest, which
# let CLEANSTACK/NULLFAIL bugs (#42, #44) pass green CI while failing on mainnet.
# Large scripts (SLH-DSA/Schnorr) are accepted here because of those disabled
# size limits; acceptance here does not show a mainnet node will relay them.
acceptnonstdtxn=0
zmqpubhashblock=tcp://*:$ZMQ_PORT
zmqpubhashtx=tcp://*:$ZMQ_PORT
zmqpubdiscardedfrommempool=tcp://*:$ZMQ_PORT
zmqpubremovedfrommempoolblock=tcp://*:$ZMQ_PORT
zmqpubinvalidtx=tcp://*:$ZMQ_PORT
invalidtxsink=ZMQ
EOL

  mkdir -p $DIR/regtest-data/$DATA_SUBDIR/regtest

  docker rm -f $CONTAINER_NAME 2>/dev/null

  docker run --platform linux/amd64 --name $CONTAINER_NAME \
    -p 127.0.0.1:$RPC_PORT:$RPC_PORT -p 127.0.0.1:$P2P_PORT:$P2P_PORT -p 127.0.0.1:$ZMQ_PORT:$ZMQ_PORT \
    --volume $DIR/regtest-data/$DATA_SUBDIR:/data \
    -d bitcoinsv/bitcoin-sv:latest \
    bitcoind -regtest -conf=/data/bitcoin.conf -printtoconsole

  echo "Waiting for node to start (RPC=$RPC_PORT, container=$CONTAINER_NAME)..."
  for i in $(seq 1 60); do
    if docker exec $CONTAINER_NAME bitcoin-cli -conf=/data/bitcoin.conf getblockcount 2>/dev/null; then
      echo "Node is ready."
      exit 0
    fi
    sleep 1
  done
  echo "Node failed to start within 60 seconds."
  docker logs $CONTAINER_NAME 2>&1 | tail -20
  exit 1

else
  docker exec $CONTAINER_NAME bitcoin-cli -conf=/data/bitcoin.conf $@
fi
