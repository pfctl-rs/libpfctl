#!/bin/sh

set -e

export CARGO_TARGET_DIR=/tmp/libpfctl-target

BIN_DIR=$(dirname "$0")
cd "${BIN_DIR}/.."

mdo cargo test
