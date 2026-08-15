# Third-party notices

## System libraries

The build links to OpenSSL supplied by the host system. Its source code is not
copied into this repository. Refer to the upstream project and distribution
package for its license terms.

GoogleTest is required only when `ZKFEDB_BUILD_TESTS=ON` and is supplied by the
host system.

## Intel Cryptography Primitives Library

The experimental AVX-512 build bundles Intel's crypto multi-buffer source
under `third_party/intel-crypto-mb`. The source and the small ZK-FEDB
long-exponent compatibility patch are distributed under the upstream
Apache License 2.0, retained at `third_party/intel-crypto-mb/LICENSE`.
The upstream project is
[`intel/cryptography-primitives`](https://github.com/intel/cryptography-primitives).
