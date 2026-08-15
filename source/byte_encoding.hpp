#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace zkfedb::detail {

inline std::array<std::uint8_t, 8> encode_uint64(std::uint64_t value) {
    std::array<std::uint8_t, 8> encoded{};
    for (std::size_t index = 0; index < encoded.size(); ++index) {
        encoded[encoded.size() - 1U - index] =
            static_cast<std::uint8_t>(value & 0xffU);
        value >>= 8U;
    }
    return encoded;
}

} // namespace zkfedb::detail
