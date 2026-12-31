#!/bin/bash
# make-block-hash-file.sh <rapidly-blockchain-export> <data directory> <Rapidly source tree> <start height>
#
# Names, in the source tree, the block that the main network's proof of stake starts after. It reads the chain
# from the data directory of a synced X-Cash node (or of any node that holds X-Cash's chain up to the block
# before <start height>) and writes
#   src/blocks/checkpoints.dat            the block hashes of the blocks 0 to <start height> - 1
#   src/cryptonote_core/blockchain.cpp    the SHA-256 of that file
#   src/cryptonote_config.h               POS_START_HEIGHT and POS_START_PARENT_ID of the main network
#
# <start height> is the height of Rapidly's first own block: a multiple of 50 above 800000. Every block below
# it is X-Cash's, and a Rapidly node takes it by its hash alone. So the chain in the data directory has to be
# the right one: compare the block id that this script prints with a second source first. Stop the node that
# uses the data directory while the script runs. Nothing is sent anywhere.
#
# Still to set by hand in src/cryptonote_config.h afterwards, for the main network: POS_GENESIS_TIME,
# POS_GENESIS_VALIDATORS, SEED_NODES and MOTHER_ADDRESS. Then build Rapidly again.
set -e
if [ $# -ne 4 ]; then sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 2; fi
EXPORT=$(realpath "$1"); DATA=$(realpath "$2"); TREE=$(realpath "$3"); START=$4
FILE=$TREE/src/blocks/checkpoints.dat; CODE=$TREE/src/cryptonote_core/blockchain.cpp; CONFIG=$TREE/src/cryptonote_config.h
[ -x "$EXPORT" ] || { echo "$1 is not a program"; exit 1; }
[ -f "$DATA/lmdb/data.mdb" ] || { echo "no block database in $2"; exit 1; }
[ -f "$FILE" ] && [ -f "$CODE" ] && [ -f "$CONFIG" ] || { echo "$3 is not a Rapidly source tree"; exit 1; }
case "$START" in ''|*[!0-9]*|0*) echo "the start height is a whole number"; exit 1;; esac
[ ${#START} -le 12 ] || { echo "the start height is too large"; exit 1; }
STEP=$(sed -n -E 's/^#define HASH_OF_HASHES_STEP +([0-9]+)$/\1/p' "$CONFIG")
[ "$STEP" = 50 ] || { echo "HASH_OF_HASHES_STEP is not 50 in $CONFIG"; exit 1; }
# (the height from which X-Cash's blocks are of the delegates' kind: Rapidly starts after some of them)
LAST_FORK=$(sed -n -E 's/^#define HF_BLOCK_HEIGHT_PROOF_OF_STAKE +([0-9]+)( .*)?$/\1/p' "$CONFIG")
[ -n "$LAST_FORK" ] || { echo "HF_BLOCK_HEIGHT_PROOF_OF_STAKE was not found in $CONFIG"; exit 1; }
[ $((START % STEP)) -eq 0 ] && [ "$START" -gt "$LAST_FORK" ] || { echo "the start height has to be a multiple of $STEP above $LAST_FORK"; exit 1; }
# the main network's settings are the first of the three networks' in the file
FIRST_OTHER=$(grep -n -m1 -E '^  namespace testnet$' "$CONFIG" | cut -d: -f1)
HEIGHT_LINE=$(grep -n -m1 -E '^  uint64_t const POS_START_HEIGHT = [0-9]+;$' "$CONFIG" | cut -d: -f1)
ID_LINE=$(grep -n -m1 -E '^  const char POS_START_PARENT_ID\[\] = "[0-9a-f]*";$' "$CONFIG" | cut -d: -f1)
[ -n "$FIRST_OTHER" ] && [ -n "$HEIGHT_LINE" ] && [ -n "$ID_LINE" ] && [ "$HEIGHT_LINE" -lt "$FIRST_OTHER" ] && [ "$ID_LINE" -lt "$FIRST_OTHER" ] \
  || { echo "the main network's POS_START_HEIGHT and POS_START_PARENT_ID were not found in $CONFIG"; exit 1; }
grep -qE '^static const char expected_block_hashes_hash\[\] = "[0-9a-f]{64}";$' "$CODE" || { echo "expected_block_hashes_hash was not found in $CODE"; exit 1; }

WORK=$(mktemp -d)
trap 'rm -f "$WORK/hashes.dat" "$WORK/export.out"; rmdir "$WORK"' EXIT
"$EXPORT" --data-dir "$DATA" --blocksdat --block-stop $((START - 1)) --output-file "$WORK/hashes.dat" > "$WORK/export.out" 2>&1 \
  || { tail -5 "$WORK/export.out"; echo "the export failed"; exit 1; }

# 4 bytes with the number of groups, then 32 bytes for each group of 50 blocks
GROUPS_WANTED=$((START / STEP))
GROUPS_IN_FILE=$(od -An -tu4 -N4 "$WORK/hashes.dat" | tr -d ' ')
[ "$(stat -c %s "$WORK/hashes.dat")" = $((4 + 32 * GROUPS_WANTED)) ] && [ "$GROUPS_IN_FILE" = "$GROUPS_WANTED" ] \
  || { echo "the data directory does not hold the blocks up to $((START - 1)): the node is not synced that far"; exit 1; }
# (the export colours its log lines, also in a file: the colour codes are taken out before the line is read)
COVERED=$(tr -d '\033' < "$WORK/export.out" | sed -E 's/\[[0-9;]*m//g' | grep -E '^covered: ' | tail -1)
ID=$(printf '%s\n' "$COVERED" | sed -n -E "s/^covered: $GROUPS_WANTED groups of $STEP blocks, blocks 0 to $((START - 1)), last block <([0-9a-f]{64})>\$/\1/p")
[ -n "$ID" ] || { echo "the export does not name its last block: $1 is not of this source tree's version"; exit 1; }

SUM=$(sha256sum "$WORK/hashes.dat" | cut -d' ' -f1)
sed -i -E "s/^(static const char expected_block_hashes_hash\[\] = \")[0-9a-f]{64}(\";)\$/\1$SUM\2/" "$CODE"
sed -i -E "${HEIGHT_LINE}s/^(  uint64_t const POS_START_HEIGHT = )[0-9]+;\$/\1$START;/" "$CONFIG"
sed -i -E "${ID_LINE}s/^(  const char POS_START_PARENT_ID\[\] = \")[0-9a-f]*(\";)\$/\1$ID\2/" "$CONFIG"
cat "$WORK/hashes.dat" > "$FILE"
echo "The last X-Cash block that Rapidly keeps: block $((START - 1)), id $ID"
echo "Rapidly's first block: height $START (POS_START_HEIGHT), on that block (POS_START_PARENT_ID)"
echo "src/blocks/checkpoints.dat covers the blocks 0 to $((START - 1)), SHA-256 $SUM"
echo "Set POS_GENESIS_TIME, POS_GENESIS_VALIDATORS, SEED_NODES and MOTHER_ADDRESS in src/cryptonote_config.h, then build Rapidly again."
