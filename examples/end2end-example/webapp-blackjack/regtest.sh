#!/bin/bash

if [ "$1" == "" ]; then
  echo "Please specify 'start', 'stop' or other bitcoin-cli command"
  exit 1
fi

if [ "$1" == "stop" ]; then
  docker exec bitcoin-sv-regtest bitcoin-cli -conf=/data/bitcoin.conf stop
  exit $?
fi  

if [ "$1" == "start" ]; then

  # Follow symlinks to the real script without executing anything: a relative
  # link target is relative to the directory that holds the link.
  SOURCE="$0"
  while [ -L "$SOURCE" ]; do
    LINK_DIR="$(cd "$(dirname "$SOURCE")" && pwd)"
    SOURCE="$(readlink "$SOURCE")"
    case "$SOURCE" in
      /*) ;;
      *) SOURCE="$LINK_DIR/$SOURCE" ;;
    esac
  done
  DIR="$(cd "$(dirname "$SOURCE")" && pwd)"

  for D in "$DIR/regtest/n1"
  do
    mkdir -p "$D"

    if [ ! -f "$D/bitcoin.conf" ]; then
      echo "Creating $D/bitcoin.conf..."
      # RPC reachability (R-153). This file used to carry
      # `rpcallowip=0.0.0.0/0`, two lines under the rpcuser/rpcpassword it also
      # writes, and the container published 18332 on every interface. Regtest
      # coins are worthless; the pattern is not, and a demo script is a template
      # people copy onto a laptop on a café network or a cloud box with a public
      # IP.
      #
      # `rpcbind` stays 0.0.0.0 — that is the address bitcoind binds INSIDE the
      # container, and a process listening only on the container's loopback
      # cannot receive a connection forwarded by `docker run -p`. The exposure is
      # closed on the two layers that decide reachability: rpcallowip below, and
      # the 127.0.0.1: prefix on every published port in the `docker run` line.
      #
      # Docker forwards from the bridge GATEWAY (172.17.0.1 by default), not
      # from 127.0.0.1, so both entries are needed.
      cat << EOL > "$D/bitcoin.conf"
port=18333
rpcbind=0.0.0.0
rpcport=18332
rpcuser=bitcoin
rpcpassword=bitcoin
rpcallowip=127.0.0.1
rpcallowip=172.16.0.0/12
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
genesisactivationheight=1
chronicleactivationheight=1
minminingtxfee=0.00000001
zmqpubhashblock=tcp://*:28332
zmqpubhashtx=tcp://*:28332
zmqpubdiscardedfrommempool=tcp://*:28332
zmqpubremovedfrommempoolblock=tcp://*:28332

zmqpubinvalidtx=tcp://*:28332
invalidtxsink=ZMQ

EOL
    elif ! grep -Eq '^[[:space:]]*chronicleactivationheight=1[[:space:]]*$' "$D/bitcoin.conf"; then
      # The settle scripts use opcodes that Chronicle re-enabled (OP_2MUL). The
      # file and the chain next to it are the user's, so only say it.
      echo "WARNING: $D/bitcoin.conf has no chronicleactivationheight=1 line, so the node may reject every settle spend." >&2
      echo "To start over with a new chain, stop the node, delete $D and run start again." >&2
    fi

  done

  mkdir -p "$DIR/regtest/n1/regtest"

  #IP=$(docker network inspect bridge --format='{{(index .IPAM.Config 0).Gateway}}')

  docker run --rm --platform linux/amd64 --name bitcoin-sv-regtest -p 127.0.0.1:18332:18332 -p 127.0.0.1:18333:18333 -p 127.0.0.1:28332:28332 --volume "$DIR/regtest/n1:/data" -d bitcoinsv/bitcoin-sv:latest bitcoind -minminingtxfee=0.00000001

else

  docker exec bitcoin-sv-regtest bitcoin-cli -conf=/data/bitcoin.conf "$@"

fi
