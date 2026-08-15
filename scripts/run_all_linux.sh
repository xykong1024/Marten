#!/usr/bin/env bash

set -uo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"

BUILD_DIR="${BUILD_DIR:-$PROJECT_ROOT/build-linux}"
if [[ -z "${MARTEN_TEST_DATA_DIR:-}" ]]; then
    MARTEN_TEST_DATA_DIR="$PROJECT_ROOT/test-data"
fi
export ZKFEDB_STATE_DIR="${ZKFEDB_STATE_DIR:-$PROJECT_ROOT/runtime-state}"
JOBS="${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)}"
RESULT_DIR="${RESULT_DIR:-$PROJECT_ROOT/results/$(date +%Y%m%d-%H%M%S)}"
REPETITIONS="${REPETITIONS:-1}"
LOG_FILE="${LOG_FILE:-$RESULT_DIR/RUN_ALL.log}"

run_unit_tests=true
run_data_tests=true
skip_build=false
benchmark_scope="full"

usage() {
    cat <<'EOF'
Usage: scripts/run_all_linux.sh [options]

Options:
  --unit-only   Build and run CTest, but do not run the complete data set.
  --data-only   Build and run the complete data set, but skip CTest.
  --quick       Run only four medium-size comparison cases (2^6-1 records).
  --d7         Run only the six 7-bit ZD/Marten-G cases at ratios
               1:1, 1:2 and 1:4.
  --skip-build  Use an existing build directory.
  -h, --help    Show this help.

Environment variables:
  BUILD_DIR, MARTEN_TEST_DATA_DIR, RESULT_DIR,
  REPETITIONS, JOBS, LOG_FILE, ZKFEDB_STATE_DIR, PREWARM_THREADS,
  PREWARM_TIMEOUT_SECONDS, SKIP_HPRIME_PREWARM
  ZKFEDB_CPU_ARCH (for Xeon w5-3433 use sapphirerapids)
  ZKFEDB_ENABLE_AVX512_MB (OFF by default; use ON on the Xeon server)
EOF
}

while (($# > 0)); do
    case "$1" in
        --unit-only)
            run_unit_tests=true
            run_data_tests=false
            ;;
        --data-only)
            run_unit_tests=false
            run_data_tests=true
            ;;
        --quick)
            benchmark_scope="quick"
            ;;
        --d7)
            benchmark_scope="d7"
            ;;
        --skip-build)
            skip_build=true
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
    shift
done

for command in cmake c++; do
    if ! command -v "$command" >/dev/null 2>&1; then
        echo "Required command is missing: $command" >&2
        exit 2
    fi
done

if [[ ! -d "$MARTEN_TEST_DATA_DIR/D" ]]; then
    echo "Marten test data was not found: $MARTEN_TEST_DATA_DIR" >&2
    exit 2
fi

if [[ "$skip_build" == false ]]; then
    generator=()
    if command -v ninja >/dev/null 2>&1; then
        generator=(-G Ninja)
    fi
    cmake -S "$PROJECT_ROOT" -B "$BUILD_DIR" "${generator[@]}" \
        -DCMAKE_BUILD_TYPE=Release \
        -DZKFEDB_BUILD_TESTS=ON \
        -DZKFEDB_BUILD_APPS=ON \
        -DZKFEDB_ENABLE_IPO=ON \
        -DZKFEDB_ENABLE_AVX512_MB="${ZKFEDB_ENABLE_AVX512_MB:-OFF}" \
        -DZKFEDB_CPU_ARCH="${ZKFEDB_CPU_ARCH:-}" \
        -DMARTEN_TEST_DATA_DIR="$MARTEN_TEST_DATA_DIR" || exit 1
    cmake --build "$BUILD_DIR" --parallel "$JOBS" || exit 1
fi

if [[ "$run_unit_tests" == true ]]; then
    ctest --test-dir "$BUILD_DIR" --output-on-failure || exit 1
fi

if [[ "$run_data_tests" == false ]]; then
    exit 0
fi

executables=(zd_main marten_m_main marten_g_main hprime_prewarm)
for executable in "${executables[@]}"; do
    if [[ ! -x "$BUILD_DIR/$executable" ]]; then
        echo "Executable was not found: $BUILD_DIR/$executable" >&2
        exit 2
    fi
done

mkdir -p "$RESULT_DIR"
BUILD_DIR="$BUILD_DIR" \
TEST_DATA_DIR="$MARTEN_TEST_DATA_DIR" \
RESULT_DIR="$RESULT_DIR" \
REPETITIONS="$REPETITIONS" \
BENCHMARK_SCOPE="$benchmark_scope" \
bash "$SCRIPT_DIR/run_paper_benchmarks.sh" 2>&1 | tee "$LOG_FILE"
exit "${PIPESTATUS[0]}"
