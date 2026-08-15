#include "zkfedb/crypto/hash.hpp"

#include <algorithm>
#include <array>
#include <memory>
#include <stdexcept>

#include <openssl/evp.h>

namespace zkfedb {
namespace {

struct DigestContextDeleter {
    void operator()(EVP_MD_CTX* context) const noexcept {
        EVP_MD_CTX_free(context);
    }
};

using DigestContext = std::unique_ptr<EVP_MD_CTX, DigestContextDeleter>;

DigestContext new_digest_context() {
    DigestContext context{EVP_MD_CTX_new()};
    if (!context) {
        throw std::runtime_error("OpenSSL: unable to allocate digest context.");
    }
    return context;
}

} // namespace

std::vector<std::uint8_t> sha256(
    std::span<const std::uint8_t> input
) {
    std::vector<std::uint8_t> output(kSha256DigestSize);
    DigestContext context = new_digest_context();
    unsigned int length = 0U;
    if (EVP_DigestInit_ex(context.get(), EVP_sha256(), nullptr) != 1 ||
        (!input.empty() &&
         EVP_DigestUpdate(context.get(), input.data(), input.size()) != 1) ||
        EVP_DigestFinal_ex(context.get(), output.data(), &length) != 1 ||
        length != kSha256DigestSize) {
        throw std::runtime_error("OpenSSL: SHA-256 failed.");
    }
    return output;
}

std::vector<std::uint8_t> sha256_counter_kdf(
    std::span<const std::uint8_t> input,
    std::size_t output_size
) {
    constexpr std::size_t maximum_blocks = 254U;
    if (output_size == 0U ||
        output_size > maximum_blocks * kSha256DigestSize) {
        throw std::invalid_argument(
            "SHA-256 KDF: requested output length is unsupported.");
    }

    std::vector<std::uint8_t> output(output_size);
    std::array<std::uint8_t, kSha256DigestSize> block{};
    std::size_t written = 0U;
    for (std::uint16_t counter = 1U; written < output_size; ++counter) {
        DigestContext context = new_digest_context();
        const std::uint8_t counter_byte = static_cast<std::uint8_t>(counter);
        unsigned int length = 0U;
        if (EVP_DigestInit_ex(context.get(), EVP_sha256(), nullptr) != 1 ||
            (!input.empty() &&
             EVP_DigestUpdate(context.get(), input.data(), input.size()) != 1) ||
            EVP_DigestUpdate(context.get(), &counter_byte, 1U) != 1 ||
            EVP_DigestFinal_ex(context.get(), block.data(), &length) != 1 ||
            length != kSha256DigestSize) {
            throw std::runtime_error("OpenSSL: SHA-256 KDF failed.");
        }
        const std::size_t count =
            std::min(kSha256DigestSize, output_size - written);
        std::copy_n(block.data(), count, output.data() + written);
        written += count;
    }
    return output;
}

} // namespace zkfedb
