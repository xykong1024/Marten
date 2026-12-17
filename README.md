# ZK-FEDB Schemes

This repository contains the implementation for the paper Marten: Simple Zero-Knowledge Functional Elementary Databases.

The project includes three implementations:

- Marten-M, an efficient Marten instantiation for monotone circuits.
- Marten-G, an efficient Marten instantiation for general circuits.
- ZD, the baseline scheme introduced in
[*Zero-Knowledge Functional Elementary Databases*](https://eprint.iacr.org/2023/156).
The paper does not provide a public implementation.

For the A/B/C comparison in Table 5, see the [ablation experiments](ablation/README.md).
They use the same input files as Tables 3 and 4 and have a separate build and runner.

## Repository layout

```text
apps/                 Programs for running ZD, Marten-M and Marten-G
include/zkfedb/       Header files
source/               Protocol implementation
tests/                Correctness tests
test-data/            Input data and expected outputs
scripts/              Scripts for generating data and running experiments
docs/                 Additional documentation
third_party/          Intel library used for AVX-512 acceleration
```

## Requirements

The code has been tested on Ubuntu 22.04 and 24.04.

For the standard OpenSSL version:

- g++ 11.4.0 or a compatible C++20 compiler
- CMake 3.21 or newer
- Ninja
- OpenSSL development libraries
- GoogleTest development libraries
- Python 3
- GNU time

On Ubuntu, install these packages with:

```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential cmake ninja-build python3 \
  libssl-dev libgtest-dev time
```

For the optional AVX-512 version, an Intel processor supporting AVX-512 IFMA
and GCC 12 are also required:

```bash
sudo apt-get install -y gcc-12 g++-12
```

Check the environment with:

```bash
g++ --version
cmake --version
openssl version
```

## Build ZK-FEDBs

### Standard OpenSSL version

This version works on ordinary x86-64 machines:

```bash
cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DZKFEDB_BUILD_APPS=ON \
  -DZKFEDB_BUILD_TESTS=ON \
  -DZKFEDB_ENABLE_IPO=ON \
  -DZKFEDB_ENABLE_AVX512_MB=OFF
cmake --build build --parallel
```

### AVX-512 version

```bash
CC=gcc-12 CXX=g++-12 cmake -S . -B build-avx512 -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DZKFEDB_BUILD_APPS=ON \
  -DZKFEDB_BUILD_TESTS=ON \
  -DZKFEDB_ENABLE_IPO=ON \
  -DZKFEDB_ENABLE_AVX512_MB=ON \
  -DZKFEDB_CPU_ARCH=sapphirerapids
cmake --build build-avx512 --parallel
```

## Run ZK-FEDBs

Run the correctness tests with:

```bash
ctest --test-dir build --output-on-failure
```

For the AVX-512 version, run:

```bash
ctest --test-dir build-avx512 --output-on-failure
./build-avx512/avx512_pow_selftest
```

Every self-test row must report `results_match=true`. Rows with four, six and
eight inputs must also report a positive `avx512_batches` value.

Run the experiments with:

```bash
# Four quick test cases
bash scripts/run_all_linux.sh --quick

# Six 7-bit ZD and Marten-G cases
bash scripts/run_all_linux.sh --d7

# All main benchmarks (Tables 3 and 4 and Figure 10)
REPETITIONS=1 bash scripts/run_all_linux.sh
```

The first run may take longer because it generates the required prime values.
Experiment results are written to `results/`.

## Implementation map

- `source/schemes/zd.cpp`: ZD23 baseline.
- `source/schemes/marten_m.cpp`: Marten-M.
- `source/schemes/marten_g.cpp`: Marten-G.
- `source/basic_protocols/set_operations.cpp`: ZD23 and efficient
  Marten ZKS-SO protocols.
- `source/basic_protocols/subprotocols.cpp`: bounded-DL, coprime and related
  subprotocols.
- `source/setup.cpp`: unknown-order RSA group and hash-to-prime setup.
- `source/crypto/`: direct OpenSSL big-integer and hash helpers.
