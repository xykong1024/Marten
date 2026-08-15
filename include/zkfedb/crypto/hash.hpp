#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace zkfedb {

inline constexpr std::size_t kSha256DigestSize = 32U;

std::vector<std::uint8_t> sha256(
    std::span<const std::uint8_t> input);

// Counter-mode SHA-256 KDF used by the Fiat--Shamir transcript.  The output
// is SHA256(input || 0x01) || SHA256(input || 0x02) || ... and is byte-for-
// byte-for-byte compatible with the artifact's established transcript format.
std::vector<std::uint8_t> sha256_counter_kdf(
    std::span<const std::uint8_t> input,
    std::size_t output_size);

} // namespace zkfedb
