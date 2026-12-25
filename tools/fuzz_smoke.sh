#!/bin/sh
# Bounded ASan fuzz smoke soak across every target in fuzz/fuzz_targets/.
#
# Uses an ephemeral corpus directory so the repository checkout stays clean.
# Runs cleanly from both local CI (`tools/ci.sh fuzz-smoke`, `voss build fuzz-smoke`)
# and GitHub Actions (`.github/workflows/ci.yml`).
set -eu

cd "$(dirname "$0")/.." || exit 2

FUZZ_RUNS="${FUZZ_RUNS:-500}"
FUZZ_MAX_SECONDS="${FUZZ_MAX_SECONDS:-15}"
FUZZ_MAX_LEN="${FUZZ_MAX_LEN:-65536}"

if ! cargo +nightly fuzz --version >/dev/null 2>&1; then
    echo "cargo-fuzz or the nightly toolchain is not installed. Install them with:" >&2
    echo "  rustup toolchain install nightly --profile minimal" >&2
    echo "  cargo install cargo-fuzz --locked" >&2
    exit 1
fi

echo "+ cargo +nightly fuzz build --dev"
cargo +nightly fuzz build --dev

tmp="$(mktemp -d "${TMPDIR:-/tmp}/sac-fuzz-smoke.XXXXXX")"
cleanup() {
    rm -rf "$tmp"
}
trap cleanup EXIT INT TERM

targets="$(cargo +nightly fuzz list)"
if [ -z "$targets" ]; then
    echo "no fuzz targets found" >&2
    exit 1
fi

for target in $targets; do
    corpus="$tmp/corpus-$target"
    artifacts="$tmp/artifacts-$target"
    mkdir -p "$corpus" "$artifacts"

    # Seed archive/CBOR readers with valid and invalid conformance vectors.
    if [ "$target" = "read_sac1" ] || [ "$target" = "salvage_and_cbor" ]; then
        if [ -d conformance/valid ]; then
            cp conformance/valid/*.sac "$corpus/" 2>/dev/null || true
        fi
        if [ -d conformance/invalid ]; then
            cp conformance/invalid/*.sac "$corpus/" 2>/dev/null || true
        fi
    fi

    echo "+ cargo +nightly fuzz run --dev $target (runs=$FUZZ_RUNS, max_total_time=${FUZZ_MAX_SECONDS}s)"
    cargo +nightly fuzz run --dev "$target" "$corpus" -- \
        -runs="$FUZZ_RUNS" \
        -max_total_time="$FUZZ_MAX_SECONDS" \
        -max_len="$FUZZ_MAX_LEN" \
        -artifact_prefix="$artifacts/"
done
