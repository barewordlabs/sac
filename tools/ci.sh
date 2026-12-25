#!/bin/sh
# Local continuous integration for SAC.
#
# SAC has no hosted CI. Run this script on request, before you publish a
# change. Each job writes its output to target/ci/<job>.log. The script runs
# every selected job, prints a summary, and exits nonzero if a job failed.
#
#   tools/ci.sh              run all jobs
#   tools/ci.sh rust python  run the named jobs
#   tools/ci.sh --list       list the jobs
#
# Environment:
#   CARGO   cargo command for the ordinary jobs (default: cargo)
#   PYTHON  Python 3 interpreter with the packages in
#           tools/sac1-requirements.txt (default: python3)
set -u

cd "$(dirname "$0")/.." || exit 2

CARGO="${CARGO:-cargo}"
PYTHON="${PYTHON:-python3}"

ALL_JOBS="rust core-only features msrv fuzz-build fuzz-smoke perf-check package python windows audit"
FEATURES="trust compression native http privacy-age serde"
LOGS="target/ci"

describe() {
    case "$1" in
        rust) echo "workspace format check, clippy and tests with all features" ;;
        core-only) echo "clippy and tests with no default features" ;;
        features) echo "tests with each optional feature alone" ;;
        msrv) echo "build with the minimum supported Rust version" ;;
        fuzz-build) echo "build the fuzz targets (nightly, cargo-fuzz)" ;;
        fuzz-smoke) echo "build and run a bounded ASan soak across all fuzz targets" ;;
        perf-check) echo "check the tools/performance benchmark crate" ;;
        package) echo "build and list the crate package" ;;
        windows) echo "lint and link the Windows build (MinGW-w64)" ;;
        audit) echo "dependencies with published advisories (cargo-audit, network)" ;;
        python) echo "independent Python reader and conformance vectors" ;;
        *) return 1 ;;
    esac
}

# Run one command and stop the job at the first failure.
step() {
    echo "+ $*"
    "$@"
}

job_rust() {
    step $CARGO fmt --all --check &&
        step $CARGO clippy --workspace --all-targets --all-features -- -D warnings &&
        step $CARGO test --workspace --all-features --lib --bins --tests --examples &&
        step $CARGO test --workspace --all-features --doc &&
        step env RUSTDOCFLAGS="-D warnings" $CARGO doc --no-deps --workspace --all-features
}

job_core_only() {
    step $CARGO clippy --all-targets --no-default-features -- -D warnings &&
        step $CARGO test --no-default-features --lib --bins --tests --examples &&
        step $CARGO test --no-default-features --doc
}

# Each optional feature must build and pass its tests alone. A feature that
# depends on another feature by accident passes the all-features job and
# fails for the user who enables only that feature.
job_features() {
    for feature in $FEATURES; do
        step $CARGO test --no-default-features --features "$feature" --lib --bins --tests --examples &&
            step $CARGO test --no-default-features --features "$feature" --doc || return 1
    done
}

job_msrv() {
    version=$(sed -n 's/^rust-version *= *"\(.*\)"$/\1/p' Cargo.toml | head -1)
    if [ -z "$version" ]; then
        echo "Cargo.toml has no rust-version"
        return 1
    fi
    if ! rustup run "$version" rustc --version >/dev/null 2>&1; then
        echo "Rust $version is not installed. Install it with:"
        echo "  rustup toolchain install $version --profile minimal"
        return 1
    fi
    step cargo "+$version" build --no-default-features &&
        step cargo "+$version" build --workspace --all-features
}

job_fuzz_build() {
    if ! cargo +nightly fuzz --version >/dev/null 2>&1; then
        echo "cargo-fuzz or the nightly toolchain is not installed. Install them with:"
        echo "  rustup toolchain install nightly --profile minimal"
        echo "  cargo install cargo-fuzz --locked"
        return 1
    fi
    step cargo +nightly fuzz build --dev
}

job_fuzz_smoke() {
    step sh tools/fuzz_smoke.sh
}

job_perf_check() {
    step $CARGO check --manifest-path tools/performance/Cargo.toml --locked
}

job_windows() {
    if ! command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
        echo "The MinGW-w64 linker is not installed. Install it with:"
        echo "  brew install mingw-w64 (macOS) or apt install gcc-mingw-w64-x86-64 (Debian)"
        return 1
    fi
    if ! rustup target list --installed | grep -q x86_64-pc-windows-gnu; then
        echo "The Rust target is not installed. Install it with:"
        echo "  rustup target add x86_64-pc-windows-gnu"
        return 1
    fi
    export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc
    step $CARGO clippy --target x86_64-pc-windows-gnu --workspace --all-features --all-targets -- -D warnings &&
        step $CARGO test --no-run --target x86_64-pc-windows-gnu --workspace --all-features --lib --bins --tests
}

# --allow-dirty lets the job run on a working tree with uncommitted changes.
job_package() {
    step $CARGO package --all-features --allow-dirty &&
        step $CARGO package --list --all-features --allow-dirty
}

job_audit() {
    if ! cargo audit --version >/dev/null 2>&1; then
        echo "cargo-audit is not installed. Install it with:"
        echo "  cargo install cargo-audit --locked"
        return 1
    fi
    step cargo audit
}

job_python() {
    if ! $PYTHON -c 'import blake3, zstandard' >/dev/null 2>&1; then
        echo "$PYTHON does not have the required packages. Install them with:"
        echo "  $PYTHON -m pip install -r tools/sac1-requirements.txt"
        return 1
    fi
    native_bin="${SAC_TEST_BINARY:-}"
    if [ -z "$native_bin" ]; then
        step $CARGO build --locked --bin sac || return 1
        native_bin="$PWD/target/debug/sac"
    fi
    step $PYTHON tools/generate_conformance.py --check &&
        step env SAC_TEST_BINARY="$native_bin" SAC_REQUIRE_NATIVE=1 $PYTHON tools/test_sac1_recover.py &&
        step env SAC_TEST_BINARY="$native_bin" SAC_REQUIRE_NATIVE=1 $PYTHON tools/test_sac1_recovery_records.py &&
        step env SAC_TEST_BINARY="$native_bin" SAC_REQUIRE_NATIVE=1 $PYTHON tools/test_sac1_hostile.py
}

if [ "${1:-}" = "--list" ]; then
    for job in $ALL_JOBS; do
        printf '%-11s %s\n' "$job" "$(describe "$job")"
    done
    exit 0
fi
if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
    sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
    exit 0
fi

jobs="${*:-$ALL_JOBS}"
for job in $jobs; do
    if ! describe "$job" >/dev/null; then
        echo "unknown job: $job (run tools/ci.sh --list)" >&2
        exit 2
    fi
done

# A custom CARGO command is handled by the standalone runner.
if [ "${SAC_CI_NO_VOSS:-0}" != "1" ] && [ "$CARGO" = cargo ] && command -v voss >/dev/null 2>&1; then
    if [ $# -eq 0 ]; then
        set -- $ALL_JOBS
    fi
    exec voss build --define "python=$PYTHON" "$@"
fi

mkdir -p "$LOGS"
failed=""
for job in $jobs; do
    log="$LOGS/$job.log"
    printf '==> %-11s %s\n' "$job" "$(describe "$job")"
    start=$(date +%s)
    if "job_$(echo "$job" | tr '-' '_')" >"$log" 2>&1; then
        echo "    ok ($(($(date +%s) - start)) s)"
    else
        echo "    FAILED ($(($(date +%s) - start)) s); last lines of $log:"
        tail -n 25 "$log" | sed 's/^/    | /'
        failed="$failed $job"
    fi
done

if [ -n "$failed" ]; then
    echo "FAILED:$failed"
    exit 1
fi
echo "All jobs passed: $jobs"
