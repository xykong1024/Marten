#!/usr/bin/env bash

set -uo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"

BUILD_DIR="${BUILD_DIR:-$PROJECT_ROOT/build-linux}"
if [[ -z "${TEST_DATA_DIR:-}" ]]; then
    TEST_DATA_DIR="$PROJECT_ROOT/test-data"
fi
RESULT_DIR="${RESULT_DIR:-$PROJECT_ROOT/results/$(date +%Y%m%d-%H%M%S)}"
REPETITIONS="${REPETITIONS:-1}"
BENCHMARK_SCOPE="${BENCHMARK_SCOPE:-full}"
ZKFEDB_STATE_DIR="${ZKFEDB_STATE_DIR:-$PROJECT_ROOT/runtime-state}"
export ZKFEDB_STATE_DIR
PREWARM_THREADS="${PREWARM_THREADS:-8}"
SKIP_HPRIME_PREWARM="${SKIP_HPRIME_PREWARM:-0}"
if [[ "$BENCHMARK_SCOPE" == "quick" ]]; then
    CASE_TIMEOUT_SECONDS="${CASE_TIMEOUT_SECONDS:-900}"
    PREWARM_TIMEOUT_SECONDS="${PREWARM_TIMEOUT_SECONDS:-3600}"
else
    CASE_TIMEOUT_SECONDS="${CASE_TIMEOUT_SECONDS:-0}"
    PREWARM_TIMEOUT_SECONDS="${PREWARM_TIMEOUT_SECONDS:-0}"
fi

usage() {
    cat <<'EOF'
Usage: scripts/run_paper_benchmarks.sh

Runs every refactored ZD, Marten-M and Marten-G data point needed for
paper Table 3, Figure 10 and Table 4. Executables must already be built.

Environment variables:
  BUILD_DIR       Directory containing zd_main, marten_m_main, marten_g_main
  TEST_DATA_DIR   Directory containing D, monotone and generic test data
  RESULT_DIR      Output directory for raw logs and CSV files
  REPETITIONS     Positive integer; default 1
  BENCHMARK_SCOPE full (default), quick or d7
  CASE_TIMEOUT_SECONDS  Per-case limit; quick default 900, full default 0
  ZKFEDB_STATE_DIR      Persistent RSA parameters and HPrime cache
  PREWARM_THREADS       HPrime cache workers; default 8
  PREWARM_TIMEOUT_SECONDS  Per-dataset prewarm limit; quick default 3600,
                           full default 0 (unlimited)
  SKIP_HPRIME_PREWARM   Set to 1 only when the cache is already complete
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
fi
if (($# != 0)); then
    echo "Unknown argument: $1" >&2
    usage >&2
    exit 2
fi
if ! [[ "$REPETITIONS" =~ ^[1-9][0-9]*$ ]]; then
    echo "REPETITIONS must be a positive integer." >&2
    exit 2
fi
if [[ "$BENCHMARK_SCOPE" != "full" && "$BENCHMARK_SCOPE" != "quick" &&
      "$BENCHMARK_SCOPE" != "d7" ]]; then
    echo "BENCHMARK_SCOPE must be full, quick or d7." >&2
    exit 2
fi
if ! [[ "$CASE_TIMEOUT_SECONDS" =~ ^[0-9]+$ ]]; then
    echo "CASE_TIMEOUT_SECONDS must be a nonnegative integer." >&2
    exit 2
fi
if ! [[ "$PREWARM_THREADS" =~ ^[1-9][0-9]*$ ]]; then
    echo "PREWARM_THREADS must be a positive integer." >&2
    exit 2
fi
if ! [[ "$PREWARM_TIMEOUT_SECONDS" =~ ^[0-9]+$ ]]; then
    echo "PREWARM_TIMEOUT_SECONDS must be a nonnegative integer." >&2
    exit 2
fi
if [[ "$SKIP_HPRIME_PREWARM" != "0" && "$SKIP_HPRIME_PREWARM" != "1" ]]; then
    echo "SKIP_HPRIME_PREWARM must be 0 or 1." >&2
    exit 2
fi
if [[ "$BENCHMARK_SCOPE" == "quick" && "$REPETITIONS" -gt 1 ]]; then
    echo "Warning: quick mode will execute $((4 * REPETITIONS)) cases."
fi

for program in zd_main marten_m_main marten_g_main; do
    if [[ ! -x "$BUILD_DIR/$program" ]]; then
        echo "Executable was not found: $BUILD_DIR/$program" >&2
        exit 2
    fi
done
if [[ "$SKIP_HPRIME_PREWARM" == "0" && ! -x "$BUILD_DIR/hprime_prewarm" ]]; then
    echo "Executable was not found: $BUILD_DIR/hprime_prewarm" >&2
    exit 2
fi
if { ((CASE_TIMEOUT_SECONDS > 0)) ||
     [[ "$SKIP_HPRIME_PREWARM" == "0" && "$PREWARM_TIMEOUT_SECONDS" -gt 0 ]]; } &&
   ! command -v timeout >/dev/null 2>&1; then
    echo "A configured timeout requires the GNU timeout command." >&2
    exit 2
fi
if [[ "$BENCHMARK_SCOPE" == "quick" ]]; then
    required_data=(
        "$TEST_DATA_DIR/D/binary_data6.txt"
        "$TEST_DATA_DIR/monotone/table/circuits/circuit6.txt"
        "$TEST_DATA_DIR/monotone/table/Df/Df6.txt"
        "$TEST_DATA_DIR/generic/circuits/circuit6-1_2.txt"
        "$TEST_DATA_DIR/generic/Df/Df6-1_2.txt"
    )
elif [[ "$BENCHMARK_SCOPE" == "d7" ]]; then
    required_data=(
        "$TEST_DATA_DIR/D/binary_data7.txt"
        "$TEST_DATA_DIR/generic/MANIFEST-D7.txt"
        "$TEST_DATA_DIR/generic/circuits/circuit7-1_1.txt"
        "$TEST_DATA_DIR/generic/circuits/circuit7-1_2.txt"
        "$TEST_DATA_DIR/generic/circuits/circuit7-1_4.txt"
        "$TEST_DATA_DIR/generic/Df/Df7-1_1.txt"
        "$TEST_DATA_DIR/generic/Df/Df7-1_2.txt"
        "$TEST_DATA_DIR/generic/Df/Df7-1_4.txt"
    )
else
    required_data=(
        "$TEST_DATA_DIR/D/binary_data3.txt"
        "$TEST_DATA_DIR/D/binary_data8.txt"
        "$TEST_DATA_DIR/monotone/table/circuits/circuit3.txt"
        "$TEST_DATA_DIR/monotone/fig/circuits/circuit7-8.txt"
        "$TEST_DATA_DIR/generic/MANIFEST-D7.txt"
        "$TEST_DATA_DIR/generic/circuits/circuit7-1_1.txt"
        "$TEST_DATA_DIR/generic/circuits/circuit7-1_2.txt"
        "$TEST_DATA_DIR/generic/circuits/circuit7-1_4.txt"
        "$TEST_DATA_DIR/generic/Df/Df7-1_1.txt"
        "$TEST_DATA_DIR/generic/Df/Df7-1_2.txt"
        "$TEST_DATA_DIR/generic/Df/Df7-1_4.txt"
    )
fi
for path in "${required_data[@]}"; do
    if [[ ! -f "$path" ]]; then
        echo "Test data was not found: $path" >&2
        exit 2
    fi
done

mkdir -p "$RESULT_DIR/raw/table3" \
             "$RESULT_DIR/raw/figure10" \
             "$RESULT_DIR/raw/table4" \
             "$ZKFEDB_STATE_DIR"

prewarm_log=""
if [[ "$SKIP_HPRIME_PREWARM" == "0" ]]; then
    prewarm_log="$RESULT_DIR/raw/hprime-prewarm.log"
    echo "Prewarming HPrime cache with $PREWARM_THREADS workers."
    echo "This setup step is outside all protocol timings."
    if [[ "$BENCHMARK_SCOPE" == "quick" ]]; then
        prewarm_bits=(6)
    elif [[ "$BENCHMARK_SCOPE" == "d7" ]]; then
        prewarm_bits=(7)
    else
        # These six databases cover every key used by Table 3, Figure 10
        # and Table 4. hprime_prewarm includes ZD's ZK-EDB/ZKS domains and
        # the Marten-M/Marten-G profiles. Persistent hits return immediately.
        prewarm_bits=(3 4 5 6 7 8)
    fi
    : >"$prewarm_log"
    for bits in "${prewarm_bits[@]}"; do
        echo "prewarm_dataset_bits=$bits" | tee -a "$prewarm_log"
        if ((PREWARM_TIMEOUT_SECONDS > 0)); then
            timeout --signal=TERM --kill-after=30s \
                "$PREWARM_TIMEOUT_SECONDS" \
                "$BUILD_DIR/hprime_prewarm" "$bits" "$bits" \
                "$TEST_DATA_DIR/D/binary_data${bits}.txt" \
                "$PREWARM_THREADS" 2>&1 | tee -a "$prewarm_log"
        else
            "$BUILD_DIR/hprime_prewarm" "$bits" "$bits" \
                "$TEST_DATA_DIR/D/binary_data${bits}.txt" \
                "$PREWARM_THREADS" 2>&1 | tee -a "$prewarm_log"
        fi
        if ((${PIPESTATUS[0]} != 0)); then
            echo "HPrime prewarm failed at 2^$bits-1 records; see $prewarm_log" >&2
            echo "Completed cache entries remain in $ZKFEDB_STATE_DIR." >&2
            exit 1
        fi
    done
fi

hprime_cache="$ZKFEDB_STATE_DIR/hprime-cache-v2-shake256.tsv"
if [[ -f "$hprime_cache" ]]; then
    hprime_cache_lines="$(wc -l <"$hprime_cache")"
    hprime_cache_bytes="$(wc -c <"$hprime_cache")"
else
    hprime_cache_lines=0
    hprime_cache_bytes=0
fi

ALL_RUNS="$RESULT_DIR/all-runs.csv"
printf '%s\n' \
    'section,scheme,d_bits,database_records,circuit_bits,ratio,record_length_bits,repetition,commit_ms,prove_ms,verify_ms,commitment_size_bytes,proof_size_bytes,accepted,exit_code,raw_log,prove_avx512_batches,prove_scalar_batch_fallbacks' \
    >"$ALL_RUNS"

total=0
failed=0

read_metric() {
    local key="$1"
    local log="$2"
    awk -F= -v wanted="$key" '$1 == wanted {print $2; exit}' "$log"
}

run_case() {
    local section="$1"
    local scheme="$2"
    local program="$3"
    local d_bits="$4"
    local circuit_bits="$5"
    local ratio="$6"
    local database="$7"
    local circuit="$8"
    local expected="$9"
    local repetition="${10}"
    local database_records=$(((1 << d_bits) - 1))
    local record_length_bits=$((2 * d_bits))
    local case_name
    if [[ -n "$ratio" ]]; then
        case_name="${scheme}-D${d_bits}-${ratio//:/_}-run${repetition}"
    else
        case_name="${scheme}-D${d_bits}-F${circuit_bits}-run${repetition}"
    fi
    local relative_log="raw/$section/$case_name.log"
    local log="$RESULT_DIR/$relative_log"

    total=$((total + 1))
    printf '[%d] %s %s |D|=2^%s-1 |f|=%s ratio=%s run=%s\n' \
        "$total" "$section" "$scheme" "$d_bits" \
        "${circuit_bits:-n/a}" "${ratio:-n/a}" "$repetition"

    {
        echo "section=$section"
        echo "scheme=$scheme"
        echo "d_bits=$d_bits"
        echo "circuit_bits=$circuit_bits"
        echo "ratio=$ratio"
        echo "record_length_bits=$record_length_bits"
        echo "repetition=$repetition"
        echo "database=$database"
        echo "circuit=$circuit"
        echo "expected=$expected"
        echo "case_timeout_seconds=$CASE_TIMEOUT_SECONDS"
        echo
        if [[ -x /usr/bin/time ]]; then
            if ((CASE_TIMEOUT_SECONDS > 0)) && command -v timeout >/dev/null 2>&1; then
                /usr/bin/time -f \
                    'wall_s=%e user_s=%U sys_s=%S max_rss_kb=%M process_exit=%x' \
                    timeout --signal=TERM --kill-after=30s \
                    "$CASE_TIMEOUT_SECONDS" \
                    "$BUILD_DIR/$program" \
                    "$d_bits" "$d_bits" "$database" "$circuit" "$expected"
            else
                /usr/bin/time -f \
                    'wall_s=%e user_s=%U sys_s=%S max_rss_kb=%M process_exit=%x' \
                    "$BUILD_DIR/$program" \
                    "$d_bits" "$d_bits" "$database" "$circuit" "$expected"
            fi
        else
            if ((CASE_TIMEOUT_SECONDS > 0)) && command -v timeout >/dev/null 2>&1; then
                timeout --signal=TERM --kill-after=30s \
                    "$CASE_TIMEOUT_SECONDS" \
                    "$BUILD_DIR/$program" \
                    "$d_bits" "$d_bits" "$database" "$circuit" "$expected"
            else
                "$BUILD_DIR/$program" \
                    "$d_bits" "$d_bits" "$database" "$circuit" "$expected"
            fi
        fi
    } >"$log" 2>&1
    local status=$?

    local commit_ms prove_ms verify_ms commitment_bytes proof_bytes accepted
    local avx512_batches scalar_batch_fallbacks
    commit_ms="$(read_metric commit_ms "$log")"
    prove_ms="$(read_metric prove_ms "$log")"
    verify_ms="$(read_metric verify_ms "$log")"
    commitment_bytes="$(read_metric commitment_size_bytes "$log")"
    proof_bytes="$(read_metric proof_size_bytes "$log")"
    accepted="$(read_metric accepted "$log")"
    avx512_batches="$(read_metric prove_avx512_batches "$log")"
    scalar_batch_fallbacks="$(read_metric prove_scalar_batch_fallbacks "$log")"

    if ((status != 0)) || [[ "$accepted" != "true" ]] ||
       [[ -z "$commit_ms" || -z "$prove_ms" || -z "$verify_ms" ]] ||
       [[ -z "$commitment_bytes" || -z "$proof_bytes" ]]; then
        failed=$((failed + 1))
        echo "  FAIL exit=$status accepted=${accepted:-missing}; raw=$log"
    else
        echo "  PASS; raw=$log"
    fi

    printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
        "$section" "$scheme" "$d_bits" "$database_records" \
        "$circuit_bits" "$ratio" "$record_length_bits" "$repetition" \
        "$commit_ms" "$prove_ms" "$verify_ms" "$commitment_bytes" "$proof_bytes" \
        "${accepted:-false}" "$status" "$relative_log" \
        "${avx512_batches:-0}" "${scalar_batch_fallbacks:-0}" >>"$ALL_RUNS"
}

if [[ "$BENCHMARK_SCOPE" == "quick" ]]; then
    # One directly comparable medium point for each paper comparison:
    # Table 3: ZD versus Marten-M with 6-bit keys and |D|=2^6-1.
    # Table 4: ZD versus Marten-G with 6-bit keys, |D|=2^6-1 and ratio 1:2.
    for repetition in $(seq 1 "$REPETITIONS"); do
        bits=6
        database="$TEST_DATA_DIR/D/binary_data6.txt"
        circuit="$TEST_DATA_DIR/monotone/table/circuits/circuit6.txt"
        expected="$TEST_DATA_DIR/monotone/table/Df/Df6.txt"
        run_case table3 ZD zd_main "$bits" "$bits" "" \
            "$database" "$circuit" "$expected" "$repetition"
        run_case table3 Marten-M marten_m_main "$bits" "$bits" "" \
            "$database" "$circuit" "$expected" "$repetition"

        ratio="1:2"
        circuit="$TEST_DATA_DIR/generic/circuits/circuit6-1_2.txt"
        expected="$TEST_DATA_DIR/generic/Df/Df6-1_2.txt"
        run_case table4 ZD zd_main "$bits" "$bits" "$ratio" \
            "$database" "$circuit" "$expected" "$repetition"
        run_case table4 Marten-G marten_g_main "$bits" "$bits" "$ratio" \
            "$database" "$circuit" "$expected" "$repetition"
    done
elif [[ "$BENCHMARK_SCOPE" == "d7" ]]; then
    # Focused regression for the final Table 4 7-bit, |D|=2^7-1 circuits. It uses the
    # same executables and run_case path as the full paper benchmark.
    for repetition in $(seq 1 "$REPETITIONS"); do
        bits=7
        database="$TEST_DATA_DIR/D/binary_data7.txt"
        for ratio_file in 1_1 1_2 1_4; do
            ratio="${ratio_file/_/:}"
            circuit="$TEST_DATA_DIR/generic/circuits/circuit7-${ratio_file}.txt"
            expected="$TEST_DATA_DIR/generic/Df/Df7-${ratio_file}.txt"
            run_case table4 ZD zd_main "$bits" "$bits" "$ratio" \
                "$database" "$circuit" "$expected" "$repetition"
            run_case table4 Marten-G marten_g_main "$bits" "$bits" "$ratio" \
                "$database" "$circuit" "$expected" "$repetition"
        done
    done
else
    # Table 3: n-bit keys, |D|=2^n-1 and |f|=2^n; ZD versus Marten-M.
    for repetition in $(seq 1 "$REPETITIONS"); do
        for bits in 3 4 5 6 7 8; do
            database="$TEST_DATA_DIR/D/binary_data${bits}.txt"
            circuit="$TEST_DATA_DIR/monotone/table/circuits/circuit${bits}.txt"
            expected="$TEST_DATA_DIR/monotone/table/Df/Df${bits}.txt"
            run_case table3 ZD zd_main "$bits" "$bits" "" \
                "$database" "$circuit" "$expected" "$repetition"
            run_case table3 Marten-M marten_m_main "$bits" "$bits" "" \
                "$database" "$circuit" "$expected" "$repetition"
        done
    done

    # Figure 10: |D| in {2^5-1,2^6-1,2^7-1}, |f| in {2^5,2^6,2^7,2^8};
    # ZD versus Marten-M.
    for repetition in $(seq 1 "$REPETITIONS"); do
        for d_bits in 5 6 7; do
            database="$TEST_DATA_DIR/D/binary_data${d_bits}.txt"
            for circuit_bits in 5 6 7 8; do
                circuit="$TEST_DATA_DIR/monotone/fig/circuits/circuit${d_bits}-${circuit_bits}.txt"
                expected="$TEST_DATA_DIR/monotone/fig/Df/Df${d_bits}-${circuit_bits}.txt"
                run_case figure10 ZD zd_main "$d_bits" "$circuit_bits" "" \
                    "$database" "$circuit" "$expected" "$repetition"
                run_case figure10 Marten-M marten_m_main \
                    "$d_bits" "$circuit_bits" "" \
                    "$database" "$circuit" "$expected" "$repetition"
            done
        done
    done

    # Table 4: n-bit keys, |D|=2^n-1 for n in {5,6,7}; general circuits with
    # NOT-gate ratios 1:1, 1:2 and 1:4; ZD versus Marten-G. The 7-bit cases use
    # the final exact 128-gate circuits.
    for repetition in $(seq 1 "$REPETITIONS"); do
        for bits in 5 6 7; do
            database="$TEST_DATA_DIR/D/binary_data${bits}.txt"
            for ratio_file in 1_1 1_2 1_4; do
                ratio="${ratio_file/_/:}"
                if [[ "$bits" -eq 7 ]]; then
                    circuit="$TEST_DATA_DIR/generic/circuits/circuit7-${ratio_file}.txt"
                    expected="$TEST_DATA_DIR/generic/Df/Df7-${ratio_file}.txt"
                else
                    circuit="$TEST_DATA_DIR/generic/circuits/circuit${bits}-${ratio_file}.txt"
                    expected="$TEST_DATA_DIR/generic/Df/Df${bits}-${ratio_file}.txt"
                fi
                run_case table4 ZD zd_main "$bits" "$bits" "$ratio" \
                    "$database" "$circuit" "$expected" "$repetition"
                run_case table4 Marten-G marten_g_main "$bits" "$bits" "$ratio" \
                    "$database" "$circuit" "$expected" "$repetition"
            done
        done
    done
fi

write_averages() {
    local section="$1"
    local destination="$2"
    awk -F, -v wanted="$section" '
        BEGIN {
            OFS=",";
            print "section","scheme","d_bits","database_records","circuit_bits","ratio",\
                  "record_length_bits","repetitions","commit_ms_avg",\
                  "prove_ms_avg","prove_s_avg","verify_ms_avg",\
                  "verify_s_avg","commitment_size_bytes_avg",\
                  "commitment_size_kib_avg","proof_size_bytes_avg",\
                  "proof_size_mib_avg","all_accepted";
        }
        NR == 1 || $1 != wanted { next }
        {
            key=$1 SUBSEP $2 SUBSEP $3 SUBSEP $4 SUBSEP $5 SUBSEP $6 SUBSEP $7;
            if (!(key in count)) {
                order[++groups]=key;
                section[key]=$1; scheme[key]=$2; db[key]=$3; dbrecords[key]=$4;
                circuit[key]=$5; ratio[key]=$6; record[key]=$7; accepted[key]=1;
            }
            count[key]++;
            commit[key]+=$9; prove[key]+=$10; verify[key]+=$11;
            commitment[key]+=$12; proof[key]+=$13;
            if ($14 != "true" || $15 != "0") accepted[key]=0;
        }
        END {
            for (i=1; i<=groups; ++i) {
                key=order[i]; n=count[key];
                avg_commit=commit[key]/n; avg_prove=prove[key]/n;
                avg_verify=verify[key]/n;
                avg_commitment=commitment[key]/n; avg_proof=proof[key]/n;
                printf "%s,%s,%s,%s,%s,%s,%s,%d,%.6f,%.6f,%.9f,%.6f,%.9f,%.3f,%.9f,%.3f,%.9f,%s\n",\
                    section[key],scheme[key],db[key],dbrecords[key],circuit[key],ratio[key],\
                    record[key],n,avg_commit,avg_prove,avg_prove/1000.0,\
                    avg_verify,avg_verify/1000.0,avg_commitment,\
                    avg_commitment/1024.0,avg_proof,avg_proof/1048576.0,\
                    accepted[key] ? "true" : "false";
            }
        }
    ' "$ALL_RUNS" >"$destination"
}

write_averages table3 "$RESULT_DIR/table3.csv"
write_averages figure10 "$RESULT_DIR/figure10.csv"
write_averages table4 "$RESULT_DIR/table4.csv"

cat >"$RESULT_DIR/RESULTS_README.txt" <<EOF
Paper benchmark results
=======================

all-runs.csv : one row per execution; raw milliseconds and bytes,
               plus proof-phase AVX-512/scalar dispatch counters
table3.csv   : averages for Table 3, ZD versus Marten-M
figure10.csv : averages for Figure 10, ZD versus Marten-M
table4.csv   : averages for Table 4, ZD versus Marten-G
raw/         : complete stdout, stderr, command inputs and resource usage

repetitions=$REPETITIONS
benchmark_scope=$BENCHMARK_SCOPE
case_timeout_seconds=$CASE_TIMEOUT_SECONDS
state_dir=$ZKFEDB_STATE_DIR
prewarm_threads=$PREWARM_THREADS
prewarm_timeout_seconds=$PREWARM_TIMEOUT_SECONDS
prewarm_log=${prewarm_log:-not_run}
hprime_cache=$hprime_cache
hprime_cache_lines=$hprime_cache_lines
hprime_cache_bytes=$hprime_cache_bytes
database_profile=all-nonzero-n-bit-keys
total_executions=$total
failed_executions=$failed
marten_zks_so_output_binding=bounded-dl-with-aborts
marten_zks_so_output_bound=2^lambda*B

Derived units are explicit: seconds=milliseconds/1000,
KiB=bytes/1024, MiB=bytes/1048576. all-runs.csv retains the original values.
EOF

cat >"$RESULT_DIR/SUMMARY.txt" <<EOF
result_dir=$RESULT_DIR
repetitions=$REPETITIONS
benchmark_scope=$BENCHMARK_SCOPE
case_timeout_seconds=$CASE_TIMEOUT_SECONDS
state_dir=$ZKFEDB_STATE_DIR
prewarm_threads=$PREWARM_THREADS
prewarm_timeout_seconds=$PREWARM_TIMEOUT_SECONDS
prewarm_log=${prewarm_log:-not_run}
hprime_cache=$hprime_cache
hprime_cache_lines=$hprime_cache_lines
hprime_cache_bytes=$hprime_cache_bytes
database_profile=all-nonzero-n-bit-keys
total_executions=$total
passed_executions=$((total - failed))
failed_executions=$failed
marten_zks_so_output_binding=bounded-dl-with-aborts
marten_zks_so_output_bound=2^lambda*B
all_runs=$ALL_RUNS
table3=$RESULT_DIR/table3.csv
figure10=$RESULT_DIR/figure10.csv
table4=$RESULT_DIR/table4.csv
raw_logs=$RESULT_DIR/raw
EOF

echo
echo "Paper benchmark finished."
echo "Total:  $total"
echo "Passed: $((total - failed))"
echo "Failed: $failed"
echo "Results: $RESULT_DIR"

if ((failed != 0)); then
    exit 1
fi
