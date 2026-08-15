#include "zkfedb/transcript.hpp"

#include <array>
#include <cstdint>
#include <stdexcept>
#include <vector>

#include "byte_encoding.hpp"
#include "zkfedb/crypto/hash.hpp"

namespace zkfedb {

namespace {

using detail::encode_uint64;

void append_encoded(ByteVector& output, const std::uint8_t* data,
                    std::size_t size) {
    const auto encoded_size =
        encode_uint64(static_cast<std::uint64_t>(size));
    output.insert(output.end(), encoded_size.begin(), encoded_size.end());
    if (size != 0) {
        output.insert(output.end(), data, data + size);
    }
}

} // namespace

Transcript::Transcript(const std::string& domain_separator)
    : domain_separator_(domain_separator) {
    if (domain_separator_.empty()) {
        throw std::invalid_argument(
            "Transcript: domain separator cannot be empty.");
    }
    reset();
}

void Transcript::append_bytes(const ByteVector& value) {
    require_appendable();
    append_encoded(state_, value.data(), value.size());
}

void Transcript::append_string(const std::string& value) {
    require_appendable();
    append_encoded(state_,
                   reinterpret_cast<const std::uint8_t*>(value.data()),
                   value.size());
}

void Transcript::append_uint64(std::uint64_t value) {
    require_appendable();
    const auto encoded = encode_uint64(value);
    append_encoded(state_, encoded.data(), encoded.size());
}

void Transcript::append_big_int(const BigInt& value) {
    ByteVector encoded = value.to_bytes();
    encoded.insert(encoded.begin(), value.is_non_negative() ? 0U : 1U);
    append_bytes(encoded);
}

void Transcript::append_group_element(const RsaGroupElement& value) {
    append_bytes(value.to_bytes());
}

void Transcript::begin_subprotocol(
    const std::string& protocol_label,
    TranscriptContext context
) {
    if (protocol_label.empty()) {
        throw std::invalid_argument(
            "Transcript: protocol label cannot be empty.");
    }
    if (round_active_) {
        throw std::logic_error(
            "Transcript: the current round has not produced a challenge.");
    }
    state_.clear();
    statement_hash_.clear();
    round_ = 0;
    statement_sealed_ = false;
    append_string(domain_separator_);
    append_string(protocol_label);
    append_uint64(context.gate_index);
    append_uint64(context.subprotocol_index);
}

void Transcript::begin_round(std::uint64_t round) {
    if (round == 0) {
        throw std::invalid_argument(
            "Transcript: round number must be positive.");
    }
    if (round_active_) {
        throw std::logic_error(
            "Transcript: the current round has not produced a challenge.");
    }
    if (!statement_sealed_) {
        statement_hash_ = sha256(state_);
        statement_sealed_ = true;
    } else if (round <= round_) {
        throw std::invalid_argument(
            "Transcript: round numbers must increase.");
    }
    state_.clear();
    round_ = round;
    round_active_ = true;
}

ByteVector Transcript::challenge_bytes(std::size_t length) {
    if (length == 0) {
        throw std::invalid_argument(
            "Transcript: challenge length must be positive.");
    }
    const ByteVector result = sha256_counter_kdf(chain_input(), length);
    finish_round(result);
    return result;
}

BigInt Transcript::challenge_big_int(const BigInt& modulus) {
    if (modulus.is_zero() || !modulus.is_non_negative()) {
        throw std::invalid_argument(
            "Transcript: challenge modulus must be positive.");
    }
    const std::size_t byte_length = modulus.to_bytes().size() + 16U;
    const ByteVector challenge =
        sha256_counter_kdf(chain_input(), byte_length);
    BigInt result;
    result.from_bytes(challenge.data(), challenge.size());
    result = result % modulus;
    ByteVector encoded = result.to_bytes();
    encoded.insert(encoded.begin(), 0U);
    finish_round(encoded);
    return result;
}

BigInt Transcript::challenge_prime(std::size_t bit_bound) {
    const ByteVector encoded_input = chain_input();
    const std::string input(
        reinterpret_cast<const char*>(encoded_input.data()),
        encoded_input.size());
    // Fiat-Shamir challenges are derived from this transcript on demand. They
    // must not be mixed into the persistent element Hprime lookup table.
    BigInt result = zkfedb::derive_prime_without_cache(input, bit_bound);
    ByteVector encoded = result.to_bytes();
    encoded.insert(encoded.begin(), 0U);
    finish_round(encoded);
    return result;
}

void Transcript::finish_subprotocol() {
    if (!round_active_) {
        throw std::logic_error(
            "Transcript: begin_round() must precede the final message.");
    }
    previous_challenge_ = sha256(chain_input());
    state_.clear();
    round_active_ = false;
}

void Transcript::reset() {
    state_.clear();
    statement_hash_.clear();
    previous_challenge_.clear();
    round_ = 0;
    statement_sealed_ = false;
    round_active_ = false;
    append_encoded(state_,
                   reinterpret_cast<const std::uint8_t*>(
                       domain_separator_.data()),
                   domain_separator_.size());
}

void Transcript::require_appendable() const {
    if (statement_sealed_ && !round_active_) {
        throw std::logic_error(
            "Transcript: begin_round() must be called before appending "
            "a round message.");
    }
}

ByteVector Transcript::chain_input() const {
    if (!round_active_) {
        throw std::logic_error(
            "Transcript: begin_round() must be called before deriving a challenge.");
    }

    ByteVector input;
    append_encoded(input, statement_hash_.data(), statement_hash_.size());
    const auto encoded_round = encode_uint64(round_);
    append_encoded(input, encoded_round.data(), encoded_round.size());
    append_encoded(input, previous_challenge_.data(),
                   previous_challenge_.size());
    append_encoded(input, state_.data(), state_.size());
    return input;
}

void Transcript::finish_round(const ByteVector& challenge) {
    previous_challenge_ = challenge;
    state_.clear();
    round_active_ = false;
}

}
