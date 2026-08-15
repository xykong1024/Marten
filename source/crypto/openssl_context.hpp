#pragma once

#include <openssl/types.h>

namespace zkfedb::detail {

// OpenSSL BN_CTX is mutable and must not be shared concurrently.  Reusing one
// context per thread avoids allocation in every arithmetic operation without
// adding a global lock.
BN_CTX* openssl_bn_context();

} // namespace zkfedb::detail
