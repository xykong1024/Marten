#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>

#include <openssl/types.h>

#include "zkfedb/crypto/bigint.hpp"

namespace zkfedb {

// Immutable data shared by every element of one RSA group.  The Montgomery
// context and AVX-512 modulus encoding are prepared once per public modulus.
struct RsaGroupContext {
    BigInt modulus;
    std::shared_ptr<BN_MONT_CTX> montgomery;
    std::size_t element_byte_length = 0U;
    std::size_t modulus_bits = 0U;
    std::array<std::uint64_t, 32U> modulus_le{};
};

} // namespace zkfedb
