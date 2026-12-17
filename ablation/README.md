# End-to-end ablation of Marten

This directory reproduces the A/B/C comparison in Table 5. Run all commands
from the **repository root** on Linux. The regular build and the main benchmark
scripts are independent of this directory.

| Variant | Database and circuit handling | ZKS-SO | Executable |
| --- | --- | --- | --- |
| A | ZD23, including the separate ZK-EDB | Original | `zd_main` |
| B | Marten-M or Marten-G | Original | `ablation_b_m_main`, `ablation_b_g_main` |
| C | Same as B | Optimized | `ablation_c_m_main`, `ablation_c_g_main` |

A/B measures the effect of switching to Marten's representation, circuit
transformation and database proof procedure. B/C measures the additional
effect of the optimized ZKS-SO protocols and their associated parameters.
On general circuits B uses an ordinary difference proof for NOT gates, while
C uses the partition proof. The comparisons measure the complete proving
and verification procedures for each variant.

## Build

Use the [project requirements](../README.md#requirements) and Python 3.8+
(standard library only). The ablation tests do not require GoogleTest.
For the portable OpenSSL build, run

```bash
cmake -S ablation -B build-ablation -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-ablation --parallel 4
```

For the paper's AVX-512 configuration on a compatible Sapphire Rapids
processor with GCC 12, use a separate build directory.

```bash
CC=gcc-12 CXX=g++-12 cmake -S ablation -B build-ablation-avx512 -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DZKFEDB_ENABLE_IPO=ON \
  -DZKFEDB_ENABLE_AVX512_MB=ON -DZKFEDB_CPU_ARCH=sapphirerapids
cmake --build build-ablation-avx512 --parallel 4
```

On other CPUs with AVX-512 IFMA support, omit the CPU-specific
`-DZKFEDB_CPU_ARCH=sapphirerapids` flag. On CPUs without the required
instructions use the OpenSSL build and omit `--require-avx512`.

## Run

The quick check uses one monotone circuit (7 records) and one general circuit
(31 records, target NOT-to-(AND+OR) ratio 1:1). It runs each variant once.
Even a quick check may take substantial time with an empty prime cache.

```bash
python3 ablation/scripts/run_ablation.py --quick
```

The full run uses the six monotone inputs from Table 3 and nine general
inputs from Table 4. For each input, the three variants use the same database,
circuit and expected result from [test-data](../test-data/). The runner
rotates the order so that each variant runs first, second and last once over
three rounds. The default full schedule contains **135 measurements**.

```bash
python3 ablation/scripts/run_ablation.py --repetitions 3
```

For the AVX-512 build, use the following commands instead. The runner
requires a positive AVX-512 batch count during proving in every measured run.

```bash
python3 ablation/scripts/run_ablation.py --build build-ablation-avx512 --quick --require-avx512
python3 ablation/scripts/run_ablation.py --build build-ablation-avx512 --repetitions 3 --require-avx512
```

To inspect the full schedule without building, generating parameters or
running proofs, use `python3 ablation/scripts/run_ablation.py --plan`.
Use `--help` for all options.

## Public parameters and prime cache

All three variants use the same 2048-bit RSA parameters for the set group
(`zd-zks`). A also uses `zd-zk-edb` for its database proof. The security
parameter is 128. B and C use their respective ZKS prime profiles computed
from the common set group. The C runners therefore differ from the regular
Marten executables, which use separate set groups.

By default the runner prepares missing parameters and deterministic Hprime
values **before timing**, then reuses them on subsequent runs. It uses
`runtime-state/ablation/` unless `ZKFEDB_STATE_DIR` or `--state` is set.
Only use a trusted cache. To prepare the full input set separately, run

```bash
python3 ablation/scripts/run_ablation.py --prepare-only --threads 8
```

To reuse existing state, place the following three files together in
`runtime-state/ablation/` or specify their directory with `--state`.

- `zd-zks-rsa-public-v1.txt`
- `zd-zk-edb-rsa-public-v1.txt`
- `hprime-cache-v2-shake256.tsv`

```bash
python3 ablation/scripts/run_ablation.py --prepare-only --reuse-only
python3 ablation/scripts/run_ablation.py --reuse-only --repetitions 3
```

With `--reuse-only`, missing files or incomplete cache coverage stop the
run before measurements. The full input set requires 1,494 distinct entries.
Extra entries are allowed. Do not modify the state while measurements are
running. The runner checks its hashes after each measurement.

## Results

Each run writes to a new directory under `results/ablation/`. To choose the
directory, pass `--output` followed by a path that does not yet exist.
The correctness tests check valid proofs, modified proofs and edge cases
before the first measurement. Their time is excluded from the results.

| File | Contents |
| --- | --- |
| `plan.csv` | Workloads, input files, execution order and repetitions |
| `state.sha256`, `correctness.log` | Public parameter and cache hashes, and test results |
| `raw/`, `all-runs.csv` | Per-process logs and individual measurements |
| `ablation-stats.csv` | Means and sample standard deviations by variant and input. The deviation is blank for one repetition. |
| `ablation-ratios.csv` | A/B, B/C and A/C ratios of unrounded means on the same input |
| `table5.csv` | Mean times in seconds (two decimals for proving, three for verification), actual internal gate counts and target NOT ratios |
| `SUCCESS.txt` | Written only after every scheduled proof has been accepted and all summaries have been saved |

The detailed CSV files use milliseconds for times and bytes for sizes.
Proving excludes commitment time, public parameter setup and prime
precomputation. A time ratio greater than one means the denominator variant
is faster. For example, B/C divides B's mean time by C's mean time.
The runner stops on a failed proof and preserves the logs. A quick run
covers only two workloads, even when its success marker is present.
