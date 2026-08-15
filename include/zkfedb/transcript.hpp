#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "zkfedb/setup.hpp"

namespace zkfedb {

using ByteVector = std::vector<std::uint8_t>;

struct TranscriptContext {
    std::uint64_t gate_index;
    std::uint64_t subprotocol_index;
};

class Transcript {
public:
    explicit Transcript(const std::string& domain_separator);

    void append_bytes(const ByteVector& value);
    void append_string(const std::string& value);
    void append_uint64(std::uint64_t value);
    void append_big_int(const BigInt& value);
    void append_group_element(const RsaGroupElement& value);

    void begin_subprotocol(const std::string& protocol_label,
                           TranscriptContext context);
    // Values appended before begin_round() form x; later values form g_i.
    void begin_round(std::uint64_t round);
    ByteVector challenge_bytes(std::size_t length);
    BigInt challenge_big_int(const BigInt& modulus);
    // Return the first prime in the XOF candidate stream below 2^bit_bound.
    BigInt challenge_prime(std::size_t bit_bound);
    // Absorb the final prover message of a subprotocol into the chain
    // without deriving another verifier challenge.
    void finish_subprotocol();
    void reset();

private:
    void require_appendable() const;
    ByteVector chain_input() const;
    void finish_round(const ByteVector& challenge);

    std::string domain_separator_;
    ByteVector state_;
    ByteVector statement_hash_;
    ByteVector previous_challenge_;
    std::uint64_t round_ = 0;
    bool statement_sealed_ = false;
    bool round_active_ = false;
};

 } // namespace zkfedb
