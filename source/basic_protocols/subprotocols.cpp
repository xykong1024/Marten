#include "zkfedb/basic_protocols/subprotocols.hpp"

#include <algorithm>
#include <array>
#include <climits>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

#include "zkfedb/transcript.hpp"

namespace zkfedb::basic_protocols {

namespace {

RsaGroupElement pow_signed(const RsaGroupElement& base,
                           const BigInt& exponent) {
    if (exponent.is_non_negative()) {
        return base.pow(exponent);
    }
    return base.pow(-exponent).inv();
}

std::vector<RsaGroupElement> pow_signed_batch(
    std::span<const RsaGroupPowTask> tasks
) {
    std::vector<BigInt> magnitudes;
    std::vector<RsaGroupPowTask> nonnegative_tasks;
    magnitudes.reserve(tasks.size());
    nonnegative_tasks.reserve(tasks.size());
    for (const RsaGroupPowTask& task : tasks) {
        magnitudes.push_back(task.exponent->is_non_negative()
                                 ? *task.exponent
                                 : -*task.exponent);
        nonnegative_tasks.push_back(
            RsaGroupPowTask{task.base, &magnitudes.back()});
    }
    std::vector<RsaGroupElement> results = pow_batch(nonnegative_tasks);
    for (std::size_t index = 0; index < tasks.size(); ++index) {
        if (!tasks[index].exponent->is_non_negative()) {
            results[index] = results[index].inv();
        }
    }
    return results;
}

BigInt randomizer_bound(const PublicParams& params) {
    if (params.security_parameter >
        static_cast<std::size_t>(INT_MAX / 2)) {
        throw std::invalid_argument(
            "NIZKDL: security parameter is too large.");
    }
    return params.order_bound.lshift(
        static_cast<int>(2U * params.security_parameter));
}

BigInt challenge_bound(const PublicParams& params) {
    const std::size_t security_parameter =
        params.security_parameter;
    if (security_parameter > static_cast<std::size_t>(INT_MAX)) {
        throw std::invalid_argument(
            "NIZKDL: security parameter is too large.");
    }
    return BigInt(1U).lshift(static_cast<int>(security_parameter));
}

void append_public_params(Transcript& transcript,
                          const PublicParams& params) {
    transcript.append_big_int(params.group.modulus());
    transcript.append_group_element(params.generator);
    transcript.append_big_int(params.order_bound);
    transcript.append_uint64(params.security_parameter);
}

BigInt absolute(const BigInt& value) {
    return value.is_non_negative() ? value : -value;
}

bool is_positive(const BigInt& value) {
    return value.is_non_negative() && !value.is_zero();
}

int security_shift(const PublicParams& params,
                   std::size_t multiplier) {
    const std::size_t security_parameter =
        params.security_parameter;
    if (multiplier == 0U ||
        security_parameter >
            static_cast<std::size_t>(INT_MAX) / multiplier) {
        throw std::invalid_argument(
            "subprotocols: security parameter is too large.");
    }
    return static_cast<int>(security_parameter * multiplier);
}

BigInt security_power(const PublicParams& params,
                      std::size_t multiplier) {
    return BigInt(1U).lshift(security_shift(params, multiplier));
}

BigInt sample_nonzero_less_than(const BigInt& upper_bound,
                                const char* protocol_name) {
    if (upper_bound <= BigInt(1U)) {
        throw std::invalid_argument(
            std::string(protocol_name) +
            ": randomizer upper bound must exceed one.");
    }
    BigInt result;
    do {
        result = random_bigint_less_than(upper_bound);
    } while (result.is_zero());
    return result;
}

struct EuclideanDivision {
    BigInt quotient;
    BigInt remainder;
};

EuclideanDivision divide_euclidean(const BigInt& dividend,
                                   const BigInt& divisor) {
    if (!is_positive(divisor)) {
        throw std::invalid_argument(
            "subprotocols: Euclidean divisor must be positive.");
    }
    BigInt remainder = dividend % divisor;
    return EuclideanDivision{
        (dividend - remainder) / divisor, std::move(remainder)};
}

struct BoundedDlAttempt {
    BigInt randomizer;
    RsaGroupElement commitment;
};

BoundedDlAttempt begin_bounded_dl(const RsaGroupElement& base,
                                  const BigInt& response_upper) {
    BigInt randomizer =
        random_bigint_less_than(response_upper);
    return BoundedDlAttempt{randomizer, base.pow(randomizer)};
}

// Starts the Marten bounded-DL protocol with the paper's symmetric
// randomizer interval [-R, R]. Sampling from [0, 2R + 1) and translating by
// R is uniform over every integer in that closed interval.
BoundedDlAttempt begin_bounded_dl_with_aborts(
    const RsaGroupElement& base,
    const BigInt& randomizer_magnitude,
    std::optional<RsaGroupElement>& base_inverse
) {
    const BigInt interval_size =
        randomizer_magnitude * BigInt(2U) + BigInt(1U);
    BigInt randomizer =
        random_bigint_less_than(interval_size) -
        randomizer_magnitude;
    if (!randomizer.is_non_negative()) {
        if (!base_inverse) {
            base_inverse = base.inv();
        }
        return BoundedDlAttempt{
            randomizer, base_inverse->pow(-randomizer)};
    }
    return BoundedDlAttempt{randomizer, base.pow(randomizer)};
}

std::optional<bounded_dl::Proof> finish_bounded_dl(
    const BoundedDlAttempt& attempt, const BigInt& challenge,
    const BigInt& exponent, const BigInt& bound,
    const PublicParams& params, bool with_aborts
) {
    const BigInt response = attempt.randomizer + challenge * exponent;
    if (with_aborts) {
        const BigInt response_bound =
            security_power(params, 1U) * bound;
        if (absolute(response) > response_bound) {
            return std::nullopt;
        }
    } else if (absolute(response) >
               security_power(params, 2U) * bound) {
        return std::nullopt;
    }
    return bounded_dl::Proof{attempt.commitment, response};
}

struct BezoutResult {
    BigInt gcd;
    BigInt first_coefficient;
    BigInt second_coefficient;
};

BezoutResult extended_gcd(const BigInt& first, const BigInt& second) {
    BigInt old_remainder = absolute(first);
    BigInt remainder = absolute(second);
    BigInt old_first_coefficient(1U);
    // Use an explicitly typed zero: BigInt also has a BIGNUM* constructor,
    // so an integer null-pointer constant would be ambiguous.
    BigInt first_coefficient;
    BigInt old_second_coefficient;
    BigInt second_coefficient(1U);

    while (!remainder.is_zero()) {
        const BigInt quotient = old_remainder / remainder;
        const BigInt next_remainder =
            old_remainder - quotient * remainder;
        old_remainder = remainder;
        remainder = next_remainder;

        const BigInt next_first_coefficient =
            old_first_coefficient - quotient * first_coefficient;
        old_first_coefficient = first_coefficient;
        first_coefficient = next_first_coefficient;

        const BigInt next_second_coefficient =
            old_second_coefficient - quotient * second_coefficient;
        old_second_coefficient = second_coefficient;
        second_coefficient = next_second_coefficient;
    }

    if (!first.is_non_negative()) {
        old_first_coefficient = -old_first_coefficient;
    }
    if (!second.is_non_negative()) {
        old_second_coefficient = -old_second_coefficient;
    }
    return BezoutResult{
        std::move(old_remainder),
        std::move(old_first_coefficient),
        std::move(old_second_coefficient)
    };
}

} // namespace

namespace poke {

Proof prove(const PublicParams& params, const RsaGroupElement& base,
            const RsaGroupElement& result, const BigInt& exponent,
            Transcript& transcript, TranscriptContext context) {
    const RsaGroupElement exponent_commitment =
        pow_signed(params.generator, exponent);
    transcript.begin_subprotocol("poke", context);
    append_public_params(transcript, params);
    transcript.append_group_element(base);
    transcript.append_group_element(result);
    transcript.begin_round(1U);
    transcript.append_group_element(exponent_commitment);
    const BigInt challenge = transcript.challenge_prime(
        std::max<std::size_t>(2U, params.security_parameter));
    EuclideanDivision division = divide_euclidean(exponent, challenge);

    Proof proof{
        exponent_commitment,
        pow_signed(base, division.quotient),
        pow_signed(params.generator, division.quotient),
        std::move(division.remainder)
    };
    transcript.begin_round(2U);
    transcript.append_group_element(proof.quotient_power);
    transcript.append_group_element(proof.generator_quotient_power);
    transcript.append_big_int(proof.remainder);
    transcript.finish_subprotocol();
    return proof;
}

bool verify(const PublicParams& params, const RsaGroupElement& base,
            const RsaGroupElement& result, const Proof& proof,
            Transcript& transcript, TranscriptContext context) {
    if (!base.has_same_group(params.generator) ||
        !result.has_same_group(params.generator) ||
        !proof.exponent_commitment.has_same_group(params.generator) ||
        !proof.quotient_power.has_same_group(params.generator) ||
        !proof.generator_quotient_power.has_same_group(params.generator)) {
        return false;
    }
    transcript.begin_subprotocol("poke", context);
    append_public_params(transcript, params);
    transcript.append_group_element(base);
    transcript.append_group_element(result);
    transcript.begin_round(1U);
    transcript.append_group_element(proof.exponent_commitment);
    const BigInt challenge = transcript.challenge_prime(
        std::max<std::size_t>(2U, params.security_parameter));
    if (!proof.remainder.is_non_negative() ||
        proof.remainder >= challenge) {
        return false;
    }

    const RsaGroupElement reconstructed_result =
        proof.quotient_power.pow_mul(
            challenge, base, proof.remainder);
    const RsaGroupElement reconstructed_commitment =
        proof.generator_quotient_power.pow_mul(
            challenge, params.generator, proof.remainder);
    const bool valid = reconstructed_result.has_same_group(result) &&
        reconstructed_result.value() == result.value() &&
        reconstructed_commitment.has_same_group(
            proof.exponent_commitment) &&
        reconstructed_commitment.value() ==
            proof.exponent_commitment.value();
    if (!valid) {
        return false;
    }
    transcript.begin_round(2U);
    transcript.append_group_element(proof.quotient_power);
    transcript.append_group_element(proof.generator_quotient_power);
    transcript.append_big_int(proof.remainder);
    transcript.finish_subprotocol();
    return true;
}

} // namespace poke

namespace dl {

Proof prove(const PublicParams& params, const RsaGroupElement& base,
            const RsaGroupElement& result, const BigInt& exponent,
            Transcript& transcript, TranscriptContext context) {
    const BigInt randomizer =
        random_bigint_less_than(randomizer_bound(params));
    const RsaGroupElement commitment = base.pow(randomizer);
    transcript.begin_subprotocol("nizk-dl", context);
    append_public_params(transcript, params);
    transcript.append_group_element(base);
    transcript.append_group_element(result);
    transcript.begin_round(1U);
    transcript.append_group_element(commitment);
    const BigInt challenge =
        transcript.challenge_big_int(challenge_bound(params));
    const BigInt response = randomizer + challenge * exponent;
    const std::array<RsaGroupPowTask, 2U> response_tasks{{
        {&base, &response}, {&params.generator, &response}}};
    std::vector<RsaGroupElement> response_powers =
        pow_signed_batch(response_tasks);
    const RsaGroupElement& response_power = response_powers[0];
    const RsaGroupElement& exponent_commitment = response_powers[1];
    transcript.begin_round(2U);
    transcript.append_group_element(response_power);
    transcript.append_group_element(exponent_commitment);
    const BigInt prime = transcript.challenge_prime(
        std::max<std::size_t>(2U, params.security_parameter));
    EuclideanDivision division = divide_euclidean(response, prime);

    const std::array<RsaGroupPowTask, 2U> quotient_tasks{{
        {&base, &division.quotient},
        {&params.generator, &division.quotient}}};
    std::vector<RsaGroupElement> quotient_powers =
        pow_signed_batch(quotient_tasks);
    Proof proof{
        commitment,
        response_power,
        poke::Proof{exponent_commitment,
                    std::move(quotient_powers[0]),
                    std::move(quotient_powers[1]),
                    std::move(division.remainder)}
    };
    transcript.begin_round(3U);
    transcript.append_group_element(proof.response_proof.quotient_power);
    transcript.append_group_element(
        proof.response_proof.generator_quotient_power);
    transcript.append_big_int(proof.response_proof.remainder);
    transcript.finish_subprotocol();
    return proof;
}

bool verify(const PublicParams& params, const RsaGroupElement& base,
            const RsaGroupElement& result, const Proof& proof,
            Transcript& transcript, TranscriptContext context) {
    if (!base.has_same_group(params.generator) ||
        !result.has_same_group(params.generator) ||
        !proof.commitment.has_same_group(params.generator) ||
        !proof.response_power.has_same_group(params.generator) ||
        !proof.response_proof.exponent_commitment.has_same_group(
            params.generator) ||
        !proof.response_proof.quotient_power.has_same_group(
            params.generator) ||
        !proof.response_proof.generator_quotient_power.has_same_group(
            params.generator)) {
        return false;
    }
    transcript.begin_subprotocol("nizk-dl", context);
    append_public_params(transcript, params);
    transcript.append_group_element(base);
    transcript.append_group_element(result);
    transcript.begin_round(1U);
    transcript.append_group_element(proof.commitment);
    const BigInt challenge =
        transcript.challenge_big_int(challenge_bound(params));
    const RsaGroupElement expected_response =
        proof.commitment.mul(result.pow(challenge));
    transcript.begin_round(2U);
    transcript.append_group_element(proof.response_power);
    transcript.append_group_element(
        proof.response_proof.exponent_commitment);
    const BigInt prime = transcript.challenge_prime(
        std::max<std::size_t>(2U, params.security_parameter));
    if (!proof.response_power.has_same_group(expected_response) ||
        proof.response_power.value() != expected_response.value() ||
        !proof.response_proof.remainder.is_non_negative() ||
        proof.response_proof.remainder >= prime) {
        return false;
    }
    const RsaGroupElement reconstructed_response =
        proof.response_proof.quotient_power.pow_mul(
            prime, base, proof.response_proof.remainder);
    const RsaGroupElement reconstructed_commitment =
        proof.response_proof.generator_quotient_power.pow_mul(
            prime, params.generator,
            proof.response_proof.remainder);
    const bool valid =
        reconstructed_response.has_same_group(proof.response_power) &&
        reconstructed_response.value() == proof.response_power.value() &&
        reconstructed_commitment.has_same_group(
            proof.response_proof.exponent_commitment) &&
        reconstructed_commitment.value() ==
            proof.response_proof.exponent_commitment.value();
    if (!valid) {
        return false;
    }
    transcript.begin_round(3U);
    transcript.append_group_element(proof.response_proof.quotient_power);
    transcript.append_group_element(
        proof.response_proof.generator_quotient_power);
    transcript.append_big_int(proof.response_proof.remainder);
    transcript.finish_subprotocol();
    return true;
}

} // namespace dl

namespace dl_two {

Proof prove(const PublicParams& params,
            const RsaGroupElement& first_base,
            const RsaGroupElement& second_base,
            const RsaGroupElement& result,
            const BigInt& first_exponent,
            const BigInt& second_exponent,
            Transcript& transcript,
            TranscriptContext context) {
    const BigInt bound = randomizer_bound(params);
    const BigInt first_randomizer =
        random_bigint_less_than(bound);
    const BigInt second_randomizer =
        random_bigint_less_than(bound);
    const RsaGroupElement commitment =
        first_base.pow_mul(
            first_randomizer, second_base, second_randomizer);
    transcript.begin_subprotocol("nizk-two-dl", context);
    append_public_params(transcript, params);
    transcript.append_group_element(first_base);
    transcript.append_group_element(second_base);
    transcript.append_group_element(result);
    transcript.begin_round(1U);
    transcript.append_group_element(commitment);
    const BigInt challenge =
        transcript.challenge_big_int(challenge_bound(params));
    const BigInt first_response =
        first_randomizer + challenge * first_exponent;
    const BigInt second_response =
        second_randomizer + challenge * second_exponent;
    const std::array<RsaGroupPowTask, 4U> response_tasks{{
        {&first_base, &first_response},
        {&second_base, &second_response},
        {&params.generator, &first_response},
        {&params.generator, &second_response}}};
    std::vector<RsaGroupElement> response_powers =
        pow_signed_batch(response_tasks);
    const RsaGroupElement& first_response_power = response_powers[0];
    const RsaGroupElement& second_response_power = response_powers[1];
    const RsaGroupElement& first_exponent_commitment = response_powers[2];
    const RsaGroupElement& second_exponent_commitment = response_powers[3];
    transcript.begin_round(2U);
    transcript.append_group_element(first_response_power);
    transcript.append_group_element(first_exponent_commitment);
    const BigInt first_prime = transcript.challenge_prime(
        std::max<std::size_t>(2U, params.security_parameter));
    EuclideanDivision first_division =
        divide_euclidean(first_response, first_prime);
    const std::array<RsaGroupPowTask, 2U> first_quotient_tasks{{
        {&first_base, &first_division.quotient},
        {&params.generator, &first_division.quotient}}};
    std::vector<RsaGroupElement> first_quotient_powers =
        pow_signed_batch(first_quotient_tasks);
    const RsaGroupElement& first_quotient_power = first_quotient_powers[0];
    const RsaGroupElement& first_generator_quotient_power =
        first_quotient_powers[1];
    transcript.begin_round(3U);
    transcript.append_group_element(first_quotient_power);
    transcript.append_group_element(first_generator_quotient_power);
    transcript.append_big_int(first_division.remainder);
    transcript.append_group_element(second_response_power);
    transcript.append_group_element(second_exponent_commitment);
    const BigInt second_prime = transcript.challenge_prime(
        std::max<std::size_t>(2U, params.security_parameter));
    EuclideanDivision second_division =
        divide_euclidean(second_response, second_prime);

    const std::array<RsaGroupPowTask, 2U> second_quotient_tasks{{
        {&second_base, &second_division.quotient},
        {&params.generator, &second_division.quotient}}};
    std::vector<RsaGroupElement> second_quotient_powers =
        pow_signed_batch(second_quotient_tasks);
    Proof proof{
        commitment,
        first_response_power,
        second_response_power,
        poke::Proof{first_exponent_commitment,
                    first_quotient_power,
                    first_generator_quotient_power,
                    std::move(first_division.remainder)},
        poke::Proof{second_exponent_commitment,
                    std::move(second_quotient_powers[0]),
                    std::move(second_quotient_powers[1]),
                    std::move(second_division.remainder)}
    };
    transcript.begin_round(4U);
    transcript.append_group_element(
        proof.second_response_proof.quotient_power);
    transcript.append_group_element(
        proof.second_response_proof.generator_quotient_power);
    transcript.append_big_int(proof.second_response_proof.remainder);
    transcript.finish_subprotocol();
    return proof;
}

bool verify(const PublicParams& params,
            const RsaGroupElement& first_base,
            const RsaGroupElement& second_base,
            const RsaGroupElement& result,
            const Proof& proof,
            Transcript& transcript,
            TranscriptContext context) {
    if (!first_base.has_same_group(params.generator) ||
        !second_base.has_same_group(params.generator) ||
        !result.has_same_group(params.generator) ||
        !proof.commitment.has_same_group(params.generator) ||
        !proof.first_response_power.has_same_group(params.generator) ||
        !proof.second_response_power.has_same_group(params.generator) ||
        !proof.first_response_proof.exponent_commitment.has_same_group(
            params.generator) ||
        !proof.first_response_proof.quotient_power.has_same_group(
            params.generator) ||
        !proof.first_response_proof.generator_quotient_power.has_same_group(
            params.generator) ||
        !proof.second_response_proof.exponent_commitment.has_same_group(
            params.generator) ||
        !proof.second_response_proof.quotient_power.has_same_group(
            params.generator) ||
        !proof.second_response_proof.generator_quotient_power.has_same_group(
            params.generator)) {
        return false;
    }
    transcript.begin_subprotocol("nizk-two-dl", context);
    append_public_params(transcript, params);
    transcript.append_group_element(first_base);
    transcript.append_group_element(second_base);
    transcript.append_group_element(result);
    transcript.begin_round(1U);
    transcript.append_group_element(proof.commitment);
    const BigInt challenge =
        transcript.challenge_big_int(challenge_bound(params));
    const RsaGroupElement expected_response =
        proof.commitment.mul(result.pow(challenge));
    const RsaGroupElement actual_response =
        proof.first_response_power.mul(proof.second_response_power);
    transcript.begin_round(2U);
    transcript.append_group_element(proof.first_response_power);
    transcript.append_group_element(
        proof.first_response_proof.exponent_commitment);
    const BigInt first_prime = transcript.challenge_prime(
        std::max<std::size_t>(2U, params.security_parameter));
    if (!proof.first_response_proof.remainder.is_non_negative() ||
        proof.first_response_proof.remainder >= first_prime) {
        return false;
    }
    transcript.begin_round(3U);
    transcript.append_group_element(
        proof.first_response_proof.quotient_power);
    transcript.append_group_element(
        proof.first_response_proof.generator_quotient_power);
    transcript.append_big_int(proof.first_response_proof.remainder);
    transcript.append_group_element(proof.second_response_power);
    transcript.append_group_element(
        proof.second_response_proof.exponent_commitment);
    const BigInt second_prime = transcript.challenge_prime(
        std::max<std::size_t>(2U, params.security_parameter));
    if (!actual_response.has_same_group(expected_response) ||
        actual_response.value() != expected_response.value() ||
        !proof.second_response_proof.remainder.is_non_negative() ||
        proof.second_response_proof.remainder >= second_prime) {
        return false;
    }
    const RsaGroupElement first_result =
        proof.first_response_proof.quotient_power.pow_mul(
            first_prime, first_base,
            proof.first_response_proof.remainder);
    const RsaGroupElement first_commitment =
        proof.first_response_proof.generator_quotient_power.pow_mul(
            first_prime, params.generator,
            proof.first_response_proof.remainder);
    const RsaGroupElement second_result =
        proof.second_response_proof.quotient_power.pow_mul(
            second_prime, second_base,
            proof.second_response_proof.remainder);
    const RsaGroupElement second_commitment =
        proof.second_response_proof.generator_quotient_power.pow_mul(
            second_prime, params.generator,
            proof.second_response_proof.remainder);
    const bool valid =
        first_result.has_same_group(proof.first_response_power) &&
        first_result.value() == proof.first_response_power.value() &&
        first_commitment.has_same_group(
            proof.first_response_proof.exponent_commitment) &&
        first_commitment.value() ==
            proof.first_response_proof.exponent_commitment.value() &&
        second_result.has_same_group(proof.second_response_power) &&
        second_result.value() == proof.second_response_power.value() &&
        second_commitment.has_same_group(
            proof.second_response_proof.exponent_commitment) &&
        second_commitment.value() ==
            proof.second_response_proof.exponent_commitment.value();
    if (!valid) {
        return false;
    }
    transcript.begin_round(4U);
    transcript.append_group_element(
        proof.second_response_proof.quotient_power);
    transcript.append_group_element(
        proof.second_response_proof.generator_quotient_power);
    transcript.append_big_int(proof.second_response_proof.remainder);
    transcript.finish_subprotocol();
    return true;
}

} // namespace dl_two

namespace bounded_dl {

Proof prove(const PublicParams& params, const RsaGroupElement& base,
            const RsaGroupElement& result, const BigInt& bound,
            const BigInt& exponent, Transcript& transcript,
            TranscriptContext context) {
    if (!is_positive(bound)) {
        throw std::invalid_argument(
            "bounded_dl::prove: bound must be positive.");
    }
    if (absolute(exponent) > bound) {
        throw std::invalid_argument(
            "bounded_dl::prove: exponent exceeds the bound.");
    }
    const BigInt response_bound = security_power(params, 2U) * bound;
    transcript.begin_subprotocol("nizk-bounded-dl", context);
    append_public_params(transcript, params);
    transcript.append_group_element(base);
    transcript.append_group_element(result);
    transcript.append_big_int(bound);
    const Transcript prefix = transcript;
    for (std::size_t attempt = 0; attempt < 1024U; ++attempt) {
        const BigInt randomizer =
            random_bigint_less_than(response_bound);
        const RsaGroupElement commitment = base.pow(randomizer);
        Transcript trial = prefix;
        trial.begin_round(1U);
        trial.append_group_element(commitment);
        const BigInt challenge =
            trial.challenge_big_int(challenge_bound(params));
        const BigInt response = randomizer + challenge * exponent;
        if (absolute(response) <= response_bound) {
            trial.begin_round(2U);
            trial.append_big_int(response);
            trial.finish_subprotocol();
            transcript = std::move(trial);
            return Proof{commitment, response};
        }
    }
    throw std::runtime_error(
        "bounded_dl::prove: response rejection sampling failed.");
}

bool verify(const PublicParams& params, const RsaGroupElement& base,
            const RsaGroupElement& result, const BigInt& bound,
            const Proof& proof, Transcript& transcript,
            TranscriptContext context) {
    if (!is_positive(bound) ||
        !base.has_same_group(params.generator) ||
        !result.has_same_group(params.generator) ||
        !proof.commitment.has_same_group(params.generator)) {
        return false;
    }
    const BigInt response_bound = security_power(params, 2U) * bound;
    if (absolute(proof.response) > response_bound) {
        return false;
    }

    transcript.begin_subprotocol("nizk-bounded-dl", context);
    append_public_params(transcript, params);
    transcript.append_group_element(base);
    transcript.append_group_element(result);
    transcript.append_big_int(bound);
    transcript.begin_round(1U);
    transcript.append_group_element(proof.commitment);
    const BigInt challenge =
        transcript.challenge_big_int(challenge_bound(params));
    const RsaGroupElement expected =
        proof.commitment.mul(result.pow(challenge));
    const RsaGroupElement actual = pow_signed(base, proof.response);
    if (!actual.has_same_group(expected) ||
        actual.value() != expected.value()) {
        return false;
    }
    transcript.begin_round(2U);
    transcript.append_big_int(proof.response);
    transcript.finish_subprotocol();
    return true;
}

Proof prove_with_aborts(const PublicParams& params,
                        const RsaGroupElement& base,
                        const RsaGroupElement& result,
                        const BigInt& bound,
                        const BigInt& exponent,
                        Transcript& transcript,
                        TranscriptContext context) {
    if (!is_positive(bound)) {
        throw std::invalid_argument(
            "bounded_dl::prove_with_aborts: bound must be positive.");
    }
    if (absolute(exponent) > bound) {
        throw std::invalid_argument(
            "bounded_dl::prove_with_aborts: exponent exceeds the bound.");
    }
    // Marten bounded-DL with aborts:
    //   r <- [-2^(lambda+1) T, 2^(lambda+1) T],
    //   c <- [2^lambda], s = r + c*x;
    // send the response only when s is in
    //   [-2^lambda T, 2^lambda T].
    const BigInt response_bound =
        security_power(params, 1U) * bound;
    const BigInt randomizer_magnitude = response_bound * BigInt(2U);
    transcript.begin_subprotocol("bounded-dl-with-aborts", context);
    append_public_params(transcript, params);
    transcript.append_group_element(base);
    transcript.append_group_element(result);
    transcript.append_big_int(bound);
    const Transcript prefix = transcript;
    std::optional<RsaGroupElement> base_inverse;
    for (std::size_t attempt = 0; attempt < 1024U; ++attempt) {
        const BoundedDlAttempt bounded_attempt =
            begin_bounded_dl_with_aborts(
                base, randomizer_magnitude, base_inverse);
        Transcript trial = prefix;
        trial.begin_round(1U);
        trial.append_group_element(bounded_attempt.commitment);
        const BigInt challenge =
            trial.challenge_big_int(challenge_bound(params));
        const BigInt response =
            bounded_attempt.randomizer + challenge * exponent;
        if (absolute(response) <= response_bound) {
            trial.begin_round(2U);
            trial.append_big_int(response);
            trial.finish_subprotocol();
            transcript = std::move(trial);
            return Proof{bounded_attempt.commitment, response};
        }
    }
    throw std::runtime_error(
        "bounded_dl::prove_with_aborts: response rejection sampling "
        "failed.");
}

bool verify_with_aborts(const PublicParams& params,
                        const RsaGroupElement& base,
                        const RsaGroupElement& result,
                        const BigInt& bound,
                        const Proof& proof,
                        Transcript& transcript,
                        TranscriptContext context) {
    if (!is_positive(bound) ||
        !base.has_same_group(params.generator) ||
        !result.has_same_group(params.generator) ||
        !proof.commitment.has_same_group(params.generator)) {
        return false;
    }
    const BigInt response_bound =
        security_power(params, 1U) * bound;
    if (absolute(proof.response) > response_bound) {
        return false;
    }

    transcript.begin_subprotocol("bounded-dl-with-aborts", context);
    append_public_params(transcript, params);
    transcript.append_group_element(base);
    transcript.append_group_element(result);
    transcript.append_big_int(bound);
    transcript.begin_round(1U);
    transcript.append_group_element(proof.commitment);
    const BigInt challenge =
        transcript.challenge_big_int(challenge_bound(params));
    const RsaGroupElement expected =
        proof.commitment.mul(result.pow(challenge));
    const RsaGroupElement actual = pow_signed(base, proof.response);
    if (!actual.has_same_group(expected) ||
        actual.value() != expected.value()) {
        return false;
    }
    transcript.begin_round(2U);
    transcript.append_big_int(proof.response);
    transcript.finish_subprotocol();
    return true;
}

} // namespace bounded_dl

namespace poe {

Proof prove(const PublicParams& params, const RsaGroupElement& base,
            const RsaGroupElement& result, const BigInt& exponent,
            Transcript& transcript, TranscriptContext context) {
    transcript.begin_subprotocol("poe", context);
    append_public_params(transcript, params);
    transcript.append_group_element(base);
    transcript.append_group_element(result);
    transcript.append_big_int(exponent);
    transcript.begin_round(1U);
    const BigInt challenge = transcript.challenge_prime(
        std::max<std::size_t>(2U, params.security_parameter));
    EuclideanDivision division = divide_euclidean(exponent, challenge);
    Proof proof{pow_signed(base, division.quotient)};
    transcript.begin_round(2U);
    transcript.append_group_element(proof.quotient_power);
    transcript.finish_subprotocol();
    return proof;
}

bool verify(const PublicParams& params, const RsaGroupElement& base,
            const RsaGroupElement& result, const BigInt& exponent,
            const Proof& proof, Transcript& transcript,
            TranscriptContext context) {
    if (!base.has_same_group(params.generator) ||
        !result.has_same_group(params.generator) ||
        !proof.quotient_power.has_same_group(params.generator)) {
        return false;
    }
    transcript.begin_subprotocol("poe", context);
    append_public_params(transcript, params);
    transcript.append_group_element(base);
    transcript.append_group_element(result);
    transcript.append_big_int(exponent);
    transcript.begin_round(1U);
    const BigInt challenge = transcript.challenge_prime(
        std::max<std::size_t>(2U, params.security_parameter));
    const EuclideanDivision division =
        divide_euclidean(exponent, challenge);
    const RsaGroupElement reconstructed =
        proof.quotient_power.pow_mul(
            challenge, base, division.remainder);
    if (!reconstructed.has_same_group(result) ||
        reconstructed.value() != result.value()) {
        return false;
    }
    transcript.begin_round(2U);
    transcript.append_group_element(proof.quotient_power);
    transcript.finish_subprotocol();
    return true;
}

} // namespace poe

namespace coprime {

namespace {

Proof prove_impl(const PublicParams& params,
                 const RsaGroupElement& first,
                 const RsaGroupElement& second,
                 const BigInt& bound,
                 const BigInt& first_exponent,
                 const BigInt& second_exponent,
                 bool with_aborts,
                 Transcript& transcript,
                 TranscriptContext context) {
    if (!is_positive(bound)) {
        throw std::invalid_argument(
            "coprime::prove: bound must be positive.");
    }
    if (first_exponent.is_zero() && second_exponent.is_zero()) {
        throw std::invalid_argument(
            "coprime::prove: both exponents cannot be zero.");
    }

    const RsaGroupElement& g = params.generator;

    const BezoutResult bezout =
        extended_gcd(first_exponent, second_exponent);
    if (bezout.gcd > bound) {
        throw std::invalid_argument(
            "coprime::prove: gcd exceeds the public bound.");
    }

    const BigInt randomizer_upper =
        security_power(params, 1U) *
        params.order_bound;
    const BigInt randomizer = sample_nonzero_less_than(
        randomizer_upper, "coprime::prove");
    const BigInt randomized_gcd_exponent = randomizer * bezout.gcd;
    const RsaGroupElement randomized_gcd =
        g.pow(randomized_gcd_exponent);
    const BigInt randomized_gcd_bound = randomizer_upper * bound;
    const BigInt first_bezout_exponent =
        randomizer * bezout.first_coefficient;
    const BigInt second_bezout_exponent =
        randomizer * bezout.second_coefficient;
    transcript.begin_subprotocol(
        with_aborts ? "coprime-with-aborts" : "coprime", context);
    append_public_params(transcript, params);
    transcript.append_group_element(first);
    transcript.append_group_element(second);
    transcript.append_big_int(bound);
    const Transcript prefix = transcript;
    std::optional<RsaGroupElement> bounded_base_inverse;
    for (std::size_t attempt = 0; attempt < 1024U; ++attempt) {
        const BigInt bounded_upper = with_aborts
            ? security_power(params, 1U) * randomized_gcd_bound * BigInt(2U)
            : security_power(params, 2U) * randomized_gcd_bound;
        const BoundedDlAttempt bounded_attempt = with_aborts
            ? begin_bounded_dl_with_aborts(
                  g, bounded_upper, bounded_base_inverse)
            : begin_bounded_dl(g, bounded_upper);
        Transcript trial = prefix;
        trial.begin_round(1U);
        trial.append_group_element(randomized_gcd);
        trial.append_group_element(bounded_attempt.commitment);
        const BigInt bounded_challenge =
            trial.challenge_big_int(challenge_bound(params));
        auto gcd_bound_proof = finish_bounded_dl(
            bounded_attempt, bounded_challenge, randomized_gcd_exponent,
            randomized_gcd_bound, params, with_aborts);
        if (!gcd_bound_proof) {
            continue;
        }

        // The bounded-DL challenge does not depend on the DL-two commitment.
        // Generate that expensive commitment only after the aborting proof has
        // accepted, so rejected attempts do not discard a two-base modular
        // exponentiation.
        const BigInt dl_bound = randomizer_bound(params);
        const BigInt first_dl_randomizer =
            random_bigint_less_than(dl_bound);
        const BigInt second_dl_randomizer =
            random_bigint_less_than(dl_bound);
        const RsaGroupElement dl_commitment =
            first.pow_mul(
                first_dl_randomizer, second, second_dl_randomizer);
        trial.begin_round(2U);
        trial.append_big_int(gcd_bound_proof->response);
        trial.append_group_element(dl_commitment);
        const BigInt dl_challenge =
            trial.challenge_big_int(challenge_bound(params));
        const BigInt first_response =
            first_dl_randomizer + dl_challenge * first_bezout_exponent;
        const BigInt second_response =
            second_dl_randomizer + dl_challenge * second_bezout_exponent;
        const std::array<RsaGroupPowTask, 4U> response_tasks{{
            {&first, &first_response},
            {&second, &second_response},
            {&g, &first_response},
            {&g, &second_response}}};
        std::vector<RsaGroupElement> response_powers =
            pow_signed_batch(response_tasks);
        const RsaGroupElement& first_response_power = response_powers[0];
        const RsaGroupElement& second_response_power = response_powers[1];
        const RsaGroupElement& first_exponent_commitment =
            response_powers[2];
        const RsaGroupElement& second_exponent_commitment =
            response_powers[3];
        trial.begin_round(3U);
        trial.append_group_element(first_response_power);
        trial.append_group_element(first_exponent_commitment);
        const BigInt first_prime = trial.challenge_prime(
            std::max<std::size_t>(2U, params.security_parameter));
        EuclideanDivision first_division =
            divide_euclidean(first_response, first_prime);
        const std::array<RsaGroupPowTask, 2U> first_quotient_tasks{{
            {&first, &first_division.quotient},
            {&g, &first_division.quotient}}};
        std::vector<RsaGroupElement> first_quotient_powers =
            pow_signed_batch(first_quotient_tasks);
        const RsaGroupElement& first_quotient_power =
            first_quotient_powers[0];
        const RsaGroupElement& first_generator_quotient_power =
            first_quotient_powers[1];
        trial.begin_round(4U);
        trial.append_group_element(first_quotient_power);
        trial.append_group_element(first_generator_quotient_power);
        trial.append_big_int(first_division.remainder);
        trial.append_group_element(second_response_power);
        trial.append_group_element(second_exponent_commitment);
        const BigInt second_prime = trial.challenge_prime(
            std::max<std::size_t>(2U, params.security_parameter));
        EuclideanDivision second_division =
            divide_euclidean(second_response, second_prime);
        const std::array<RsaGroupPowTask, 2U> second_quotient_tasks{{
            {&second, &second_division.quotient},
            {&g, &second_division.quotient}}};
        std::vector<RsaGroupElement> second_quotient_powers =
            pow_signed_batch(second_quotient_tasks);
        Proof proof{
            randomized_gcd, *gcd_bound_proof,
            dl_two::Proof{
                dl_commitment, first_response_power, second_response_power,
                poke::Proof{first_exponent_commitment,
                            first_quotient_power,
                            first_generator_quotient_power,
                            first_division.remainder},
                poke::Proof{second_exponent_commitment,
                            std::move(second_quotient_powers[0]),
                            std::move(second_quotient_powers[1]),
                            second_division.remainder}}};
        trial.begin_round(5U);
        trial.append_group_element(
            proof.bezout_relation.second_response_proof.quotient_power);
        trial.append_group_element(
            proof.bezout_relation.second_response_proof
                .generator_quotient_power);
        trial.append_big_int(
            proof.bezout_relation.second_response_proof.remainder);
        trial.finish_subprotocol();
        transcript = std::move(trial);
        return proof;
    }
    throw std::runtime_error(
        "coprime::prove: response rejection sampling failed.");
}

bool verify_impl(const PublicParams& params,
                 const RsaGroupElement& first,
                 const RsaGroupElement& second,
                 const BigInt& bound,
                 const Proof& proof,
                 bool with_aborts,
                 Transcript& transcript,
                 TranscriptContext context) {
    if (!is_positive(bound) ||
        !first.has_same_group(params.generator) ||
        !second.has_same_group(params.generator) ||
        !proof.randomized_gcd.has_same_group(params.generator) ||
        proof.randomized_gcd.is_identity() ||
        !proof.gcd_bound_proof.commitment.has_same_group(params.generator) ||
        !proof.bezout_relation.commitment.has_same_group(params.generator) ||
        !proof.bezout_relation.first_response_power.has_same_group(
            params.generator) ||
        !proof.bezout_relation.second_response_power.has_same_group(
            params.generator) ||
        !proof.bezout_relation.first_response_proof.exponent_commitment
             .has_same_group(params.generator) ||
        !proof.bezout_relation.first_response_proof.quotient_power
             .has_same_group(params.generator) ||
        !proof.bezout_relation.first_response_proof.generator_quotient_power
             .has_same_group(params.generator) ||
        !proof.bezout_relation.second_response_proof.exponent_commitment
             .has_same_group(params.generator) ||
        !proof.bezout_relation.second_response_proof.quotient_power
             .has_same_group(params.generator) ||
        !proof.bezout_relation.second_response_proof.generator_quotient_power
             .has_same_group(params.generator)) {
        return false;
    }
    const BigInt randomized_gcd_bound =
        security_power(params, 1U) *
        params.order_bound * bound;
    transcript.begin_subprotocol(
        with_aborts ? "coprime-with-aborts" : "coprime", context);
    append_public_params(transcript, params);
    transcript.append_group_element(first);
    transcript.append_group_element(second);
    transcript.append_big_int(bound);
    transcript.begin_round(1U);
    transcript.append_group_element(proof.randomized_gcd);
    transcript.append_group_element(proof.gcd_bound_proof.commitment);
    const BigInt bounded_challenge =
        transcript.challenge_big_int(challenge_bound(params));
    transcript.begin_round(2U);
    transcript.append_big_int(proof.gcd_bound_proof.response);
    transcript.append_group_element(proof.bezout_relation.commitment);
    const BigInt dl_challenge =
        transcript.challenge_big_int(challenge_bound(params));
    const BigInt ordinary_response_bound =
        security_power(params, 2U) * randomized_gcd_bound;
    const BigInt abort_response_bound =
        security_power(params, 1U) * randomized_gcd_bound;
    if ((!with_aborts &&
         absolute(proof.gcd_bound_proof.response) >
             ordinary_response_bound) ||
        (with_aborts &&
         absolute(proof.gcd_bound_proof.response) >
             abort_response_bound)) {
        return false;
    }
    const RsaGroupElement bounded_actual =
        pow_signed(params.generator, proof.gcd_bound_proof.response);
    const RsaGroupElement bounded_expected =
        proof.gcd_bound_proof.commitment.mul(
            proof.randomized_gcd.pow(bounded_challenge));
    const RsaGroupElement dl_actual =
        proof.bezout_relation.first_response_power.mul(
            proof.bezout_relation.second_response_power);
    const RsaGroupElement dl_expected =
        proof.bezout_relation.commitment.mul(
            proof.randomized_gcd.pow(dl_challenge));
    if (!bounded_actual.has_same_group(bounded_expected) ||
        bounded_actual.value() != bounded_expected.value() ||
        !dl_actual.has_same_group(dl_expected) ||
        dl_actual.value() != dl_expected.value()) {
        return false;
    }
    transcript.begin_round(3U);
    transcript.append_group_element(
        proof.bezout_relation.first_response_power);
    transcript.append_group_element(
        proof.bezout_relation.first_response_proof.exponent_commitment);
    const BigInt first_prime = transcript.challenge_prime(
        std::max<std::size_t>(2U, params.security_parameter));
    if (!proof.bezout_relation.first_response_proof.remainder
             .is_non_negative() ||
        proof.bezout_relation.first_response_proof.remainder >= first_prime) {
        return false;
    }
    transcript.begin_round(4U);
    transcript.append_group_element(
        proof.bezout_relation.first_response_proof.quotient_power);
    transcript.append_group_element(
        proof.bezout_relation.first_response_proof
            .generator_quotient_power);
    transcript.append_big_int(
        proof.bezout_relation.first_response_proof.remainder);
    transcript.append_group_element(
        proof.bezout_relation.second_response_power);
    transcript.append_group_element(
        proof.bezout_relation.second_response_proof.exponent_commitment);
    const BigInt second_prime = transcript.challenge_prime(
        std::max<std::size_t>(2U, params.security_parameter));
    const auto valid_poke = [&](const RsaGroupElement& base,
                                const RsaGroupElement& output,
                                const poke::Proof& p,
                                const BigInt& prime) {
        if (!p.remainder.is_non_negative() || p.remainder >= prime) {
            return false;
        }
        const RsaGroupElement reconstructed_output =
            p.quotient_power.pow_mul(prime, base, p.remainder);
        const RsaGroupElement reconstructed_commitment =
            p.generator_quotient_power.pow_mul(
                prime, params.generator, p.remainder);
        return reconstructed_output.has_same_group(output) &&
               reconstructed_output.value() == output.value() &&
               reconstructed_commitment.has_same_group(
                   p.exponent_commitment) &&
               reconstructed_commitment.value() ==
                   p.exponent_commitment.value();
    };
    const bool valid =
        valid_poke(first,
                   proof.bezout_relation.first_response_power,
                   proof.bezout_relation.first_response_proof,
                   first_prime) &&
        valid_poke(second,
                   proof.bezout_relation.second_response_power,
                   proof.bezout_relation.second_response_proof,
                   second_prime);
    if (!valid) {
        return false;
    }
    transcript.begin_round(5U);
    transcript.append_group_element(
        proof.bezout_relation.second_response_proof.quotient_power);
    transcript.append_group_element(
        proof.bezout_relation.second_response_proof
            .generator_quotient_power);
    transcript.append_big_int(
        proof.bezout_relation.second_response_proof.remainder);
    transcript.finish_subprotocol();
    return true;
}

} // namespace

Proof prove(const PublicParams& params, const RsaGroupElement& first,
            const RsaGroupElement& second, const BigInt& bound,
            const BigInt& first_exponent,
            const BigInt& second_exponent,
            Transcript& transcript, TranscriptContext context) {
    return prove_impl(params, first, second, bound, first_exponent,
                      second_exponent, false, transcript, context);
}

bool verify(const PublicParams& params, const RsaGroupElement& first,
            const RsaGroupElement& second, const BigInt& bound,
            const Proof& proof, Transcript& transcript,
            TranscriptContext context) {
    return verify_impl(params, first, second, bound, proof, false,
                       transcript, context);
}

Proof prove_with_aborts(const PublicParams& params,
                        const RsaGroupElement& first,
                        const RsaGroupElement& second,
                        const BigInt& bound,
                        const BigInt& first_exponent,
                        const BigInt& second_exponent,
                        Transcript& transcript,
                        TranscriptContext context) {
    return prove_impl(params, first, second, bound, first_exponent,
                      second_exponent, true, transcript, context);
}

bool verify_with_aborts(const PublicParams& params,
                        const RsaGroupElement& first,
                        const RsaGroupElement& second,
                        const BigInt& bound,
                        const Proof& proof,
                        Transcript& transcript,
                        TranscriptContext context) {
    return verify_impl(params, first, second, bound, proof, true,
                       transcript, context);
}

} // namespace coprime

namespace pseudo_ddh {

Proof prove(const PublicParams& params, const RsaGroupElement& first,
            const RsaGroupElement& second, const RsaGroupElement& result,
            const BigInt& bound, const BigInt& first_coefficient,
            const BigInt& second_coefficient,
            const BigInt& product_coefficient,
            const BigInt& first_hidden_exponent,
            const BigInt& second_hidden_exponent,
            Transcript& transcript,
            TranscriptContext context) {
    const BigInt product_hidden_exponent =
        first_hidden_exponent * second_hidden_exponent;
    const std::array<RsaGroupPowTask, 3U> hidden_tasks{{
        {&params.generator, &first_hidden_exponent},
        {&params.generator, &second_hidden_exponent},
        {&params.generator, &product_hidden_exponent}}};
    std::vector<RsaGroupElement> hidden_powers = pow_batch(hidden_tasks);
    return prove(
        params, first, second, result, bound, first_coefficient,
        second_coefficient, product_coefficient, first_hidden_exponent,
        second_hidden_exponent, hidden_powers[0], hidden_powers[1],
        hidden_powers[2], transcript, context);
}

Proof prove(const PublicParams& params, const RsaGroupElement& first,
            const RsaGroupElement& second, const RsaGroupElement& result,
            const BigInt& bound, const BigInt& first_coefficient,
            const BigInt& second_coefficient,
            const BigInt& product_coefficient,
            const BigInt& first_hidden_exponent,
            const BigInt& second_hidden_exponent,
            const RsaGroupElement& first_hidden_power,
            const RsaGroupElement& second_hidden_power,
            const RsaGroupElement& product_hidden_power,
            Transcript& transcript,
            TranscriptContext context) {
    if (!first_hidden_power.has_same_group(params.generator) ||
        !second_hidden_power.has_same_group(params.generator) ||
        !product_hidden_power.has_same_group(params.generator)) {
        throw std::invalid_argument(
            "pseudo_ddh::prove: cached hidden power group mismatch.");
    }
    const BigInt& order_bound = params.order_bound;
    const BigInt mask_randomizer_upper =
        security_power(params, 2U) * order_bound;
    const BigInt first_randomizer = sample_nonzero_less_than(
        mask_randomizer_upper, "pseudo_ddh::prove");
    const BigInt second_randomizer = sample_nonzero_less_than(
        mask_randomizer_upper, "pseudo_ddh::prove");
    const RsaGroupElement& g = params.generator;
    const BigInt product_randomizer = first_randomizer * second_randomizer;
    const std::array<RsaGroupPowTask, 3U> mask_tasks{{
        {&first_hidden_power, &first_randomizer},
        {&second_hidden_power, &second_randomizer},
        {&product_hidden_power, &product_randomizer}}};
    std::vector<RsaGroupElement> masks = pow_batch(mask_tasks);
    const RsaGroupElement& first_mask = masks[0];
    const RsaGroupElement& second_mask = masks[1];
    const RsaGroupElement& product_mask = masks[2];

    transcript.begin_subprotocol("pseudo-ddh", context);
    append_public_params(transcript, params);
    transcript.append_group_element(first);
    transcript.append_group_element(second);
    transcript.append_group_element(result);
    transcript.append_big_int(bound);
    transcript.begin_round(1U);
    transcript.append_group_element(first_mask);
    transcript.append_group_element(second_mask);
    transcript.append_group_element(product_mask);
    const BigInt first_prime = transcript.challenge_prime(
        std::max<std::size_t>(2U, params.security_parameter));
    transcript.begin_round(2U);
    const BigInt second_prime = transcript.challenge_prime(
        std::max<std::size_t>(2U, params.security_parameter));
    EuclideanDivision first_division = divide_euclidean(
        first_randomizer * first_hidden_exponent, first_prime);
    EuclideanDivision second_division = divide_euclidean(
        second_randomizer * second_hidden_exponent, second_prime);
    const std::array<RsaGroupPowTask, 3U> quotient_tasks{{
        {&g, &first_division.quotient},
        {&second_mask, &first_division.quotient},
        {&g, &second_division.quotient}}};
    std::vector<RsaGroupElement> quotient_powers =
        pow_signed_batch(quotient_tasks);
    const RsaGroupElement& first_quotient_power = quotient_powers[0];
    const RsaGroupElement& cross_quotient_power = quotient_powers[1];
    const RsaGroupElement& second_quotient_power = quotient_powers[2];

    const BigInt blinding_upper =
        security_power(params, 1U) * order_bound;
    const BigInt first_blinder = sample_nonzero_less_than(
        blinding_upper, "pseudo_ddh::prove");
    const BigInt second_blinder = sample_nonzero_less_than(
        blinding_upper, "pseudo_ddh::prove");
    const BigInt product_blinder = sample_nonzero_less_than(
        blinding_upper, "pseudo_ddh::prove");
    const BigInt first_randomized_exponent =
        first_randomizer * first_blinder;
    const BigInt second_randomized_exponent =
        second_randomizer * second_blinder;
    const BigInt product_randomized_exponent =
        first_randomizer * second_randomizer * product_blinder;
    const std::array<RsaGroupPowTask, 3U> blinding_tasks{{
        {&first, &first_randomized_exponent},
        {&second, &second_randomized_exponent},
        {&result, &product_randomized_exponent}}};
    std::vector<RsaGroupElement> blindings = pow_batch(blinding_tasks);
    const RsaGroupElement& first_blinding = blindings[0];
    const RsaGroupElement& second_blinding = blindings[1];
    const RsaGroupElement& product_blinding = blindings[2];

    const BigInt linear_randomizer_bound =
        security_power(params, 3U) * order_bound * order_bound;
    const BigInt coefficient_bound =
        security_power(params, 1U) * order_bound * bound;
    const BigInt product_randomizer_bound =
        security_power(params, 5U) * order_bound * order_bound *
        order_bound;
    const BigInt first_coefficient_exponent =
        first_coefficient * first_blinder;
    const BigInt second_coefficient_exponent =
        second_coefficient * second_blinder;
    const BigInt product_coefficient_exponent =
        product_coefficient * product_blinder;
    const Transcript prefix = transcript;
    for (std::size_t attempt = 0; attempt < 1024U; ++attempt) {
        const BigInt linear_attempt_bound =
            security_power(params, 2U) * linear_randomizer_bound;
        const BigInt coefficient_attempt_bound =
            security_power(params, 2U) * coefficient_bound;
        const BigInt product_attempt_bound =
            security_power(params, 2U) * product_randomizer_bound;
        std::array<BigInt, 6U> attempt_randomizers{
            random_bigint_less_than(linear_attempt_bound),
            random_bigint_less_than(coefficient_attempt_bound),
            random_bigint_less_than(linear_attempt_bound),
            random_bigint_less_than(coefficient_attempt_bound),
            random_bigint_less_than(product_attempt_bound),
            random_bigint_less_than(coefficient_attempt_bound)};
        const std::array<RsaGroupPowTask, 6U> attempt_tasks{{
            {&first, &attempt_randomizers[0]},
            {&first_mask, &attempt_randomizers[1]},
            {&second, &attempt_randomizers[2]},
            {&second_mask, &attempt_randomizers[3]},
            {&result, &attempt_randomizers[4]},
            {&product_mask, &attempt_randomizers[5]}}};
        std::vector<RsaGroupElement> attempt_commitments =
            pow_batch(attempt_tasks);
        const BoundedDlAttempt p1{
            std::move(attempt_randomizers[0]),
            std::move(attempt_commitments[0])};
        const BoundedDlAttempt p2{
            std::move(attempt_randomizers[1]),
            std::move(attempt_commitments[1])};
        const BoundedDlAttempt p3{
            std::move(attempt_randomizers[2]),
            std::move(attempt_commitments[2])};
        const BoundedDlAttempt p4{
            std::move(attempt_randomizers[3]),
            std::move(attempt_commitments[3])};
        const BoundedDlAttempt p5{
            std::move(attempt_randomizers[4]),
            std::move(attempt_commitments[4])};
        const BoundedDlAttempt p6{
            std::move(attempt_randomizers[5]),
            std::move(attempt_commitments[5])};
        Transcript trial = prefix;
        trial.begin_round(3U);
        trial.append_group_element(first_quotient_power);
        trial.append_group_element(cross_quotient_power);
        trial.append_group_element(second_quotient_power);
        trial.append_big_int(first_division.remainder);
        trial.append_big_int(second_division.remainder);
        trial.append_group_element(first_blinding);
        trial.append_group_element(second_blinding);
        trial.append_group_element(product_blinding);
        trial.append_group_element(p1.commitment);
        const BigInt c1 = trial.challenge_big_int(challenge_bound(params));
        auto q1 = finish_bounded_dl(p1, c1, first_randomized_exponent,
                                    linear_randomizer_bound, params, false);
        if (!q1) {
            continue;
        }
        trial.begin_round(4U);
        trial.append_big_int(q1->response);
        trial.append_group_element(p2.commitment);
        const BigInt c2 = trial.challenge_big_int(challenge_bound(params));
        auto q2 = finish_bounded_dl(p2, c2, first_coefficient_exponent,
                                    coefficient_bound, params, false);
        if (!q2) {
            continue;
        }
        trial.begin_round(5U);
        trial.append_big_int(q2->response);
        trial.append_group_element(p3.commitment);
        const BigInt c3 = trial.challenge_big_int(challenge_bound(params));
        auto q3 = finish_bounded_dl(p3, c3, second_randomized_exponent,
                                    linear_randomizer_bound, params, false);
        if (!q3) {
            continue;
        }
        trial.begin_round(6U);
        trial.append_big_int(q3->response);
        trial.append_group_element(p4.commitment);
        const BigInt c4 = trial.challenge_big_int(challenge_bound(params));
        auto q4 = finish_bounded_dl(p4, c4, second_coefficient_exponent,
                                    coefficient_bound, params, false);
        if (!q4) {
            continue;
        }
        trial.begin_round(7U);
        trial.append_big_int(q4->response);
        trial.append_group_element(p5.commitment);
        const BigInt c5 = trial.challenge_big_int(challenge_bound(params));
        auto q5 = finish_bounded_dl(p5, c5, product_randomized_exponent,
                                    product_randomizer_bound, params, false);
        if (!q5) {
            continue;
        }
        trial.begin_round(8U);
        trial.append_big_int(q5->response);
        trial.append_group_element(p6.commitment);
        const BigInt c6 = trial.challenge_big_int(challenge_bound(params));
        auto q6 = finish_bounded_dl(p6, c6, product_coefficient_exponent,
                                    coefficient_bound, params, false);
        if (q6) {
            trial.begin_round(9U);
            trial.append_big_int(q6->response);
            trial.finish_subprotocol();
            transcript = std::move(trial);
            return Proof{first_mask, second_mask, product_mask,
                         first_quotient_power, cross_quotient_power,
                         second_quotient_power, first_division.remainder,
                         second_division.remainder, first_blinding,
                         second_blinding, product_blinding, *q1, *q2,
                         *q3, *q4, *q5, *q6};
        }
    }
    throw std::runtime_error(
        "pseudo_ddh::prove: response rejection sampling failed.");
}

bool verify(const PublicParams& params, const RsaGroupElement& first,
            const RsaGroupElement& second, const RsaGroupElement& result,
            const BigInt& bound, const Proof& proof,
            Transcript& transcript, TranscriptContext context) {
    if (!is_positive(bound) ||
        !first.has_same_group(params.generator) ||
        !second.has_same_group(params.generator) ||
        !result.has_same_group(params.generator) ||
        !proof.first_mask.has_same_group(params.generator) ||
        !proof.second_mask.has_same_group(params.generator) ||
        !proof.product_mask.has_same_group(params.generator) ||
        !proof.first_quotient_power.has_same_group(params.generator) ||
        !proof.cross_quotient_power.has_same_group(params.generator) ||
        !proof.second_quotient_power.has_same_group(params.generator) ||
        !proof.first_blinding.has_same_group(params.generator) ||
        !proof.second_blinding.has_same_group(params.generator) ||
        !proof.product_blinding.has_same_group(params.generator) ||
        proof.product_blinding.is_identity() ||
        !proof.first_randomizer_proof.commitment.has_same_group(
            params.generator) ||
        !proof.first_coefficient_proof.commitment.has_same_group(
            params.generator) ||
        !proof.second_randomizer_proof.commitment.has_same_group(
            params.generator) ||
        !proof.second_coefficient_proof.commitment.has_same_group(
            params.generator) ||
        !proof.product_randomizer_proof.commitment.has_same_group(
            params.generator) ||
        !proof.product_coefficient_proof.commitment.has_same_group(
            params.generator)) {
        return false;
    }

    transcript.begin_subprotocol("pseudo-ddh", context);
    append_public_params(transcript, params);
    transcript.append_group_element(first);
    transcript.append_group_element(second);
    transcript.append_group_element(result);
    transcript.append_big_int(bound);
    transcript.begin_round(1U);
    transcript.append_group_element(proof.first_mask);
    transcript.append_group_element(proof.second_mask);
    transcript.append_group_element(proof.product_mask);
    const BigInt first_prime = transcript.challenge_prime(
        std::max<std::size_t>(2U, params.security_parameter));
    transcript.begin_round(2U);
    const BigInt second_prime = transcript.challenge_prime(
        std::max<std::size_t>(2U, params.security_parameter));
    if (!proof.first_remainder.is_non_negative() ||
        proof.first_remainder >= first_prime ||
        !proof.second_remainder.is_non_negative() ||
        proof.second_remainder >= second_prime) {
        return false;
    }

    const RsaGroupElement& g = params.generator;
    const RsaGroupElement reconstructed_first_mask =
        proof.first_quotient_power.pow_mul(
            first_prime, g, proof.first_remainder);
    const RsaGroupElement reconstructed_product_mask =
        proof.cross_quotient_power.pow_mul(
            first_prime, proof.second_mask, proof.first_remainder);
    const RsaGroupElement reconstructed_second_mask =
        proof.second_quotient_power.pow_mul(
            second_prime, g, proof.second_remainder);
    if (!reconstructed_first_mask.has_same_group(proof.first_mask) ||
        reconstructed_first_mask.value() != proof.first_mask.value() ||
        !reconstructed_product_mask.has_same_group(proof.product_mask) ||
        reconstructed_product_mask.value() != proof.product_mask.value() ||
        !reconstructed_second_mask.has_same_group(proof.second_mask) ||
        reconstructed_second_mask.value() != proof.second_mask.value()) {
        return false;
    }

    const BigInt& order_bound = params.order_bound;
    const BigInt linear_randomizer_bound =
        security_power(params, 3U) * order_bound * order_bound;
    const BigInt coefficient_bound =
        security_power(params, 1U) * order_bound * bound;
    const BigInt product_randomizer_bound =
        security_power(params, 5U) * order_bound * order_bound *
        order_bound;
    transcript.begin_round(3U);
    transcript.append_group_element(proof.first_quotient_power);
    transcript.append_group_element(proof.cross_quotient_power);
    transcript.append_group_element(proof.second_quotient_power);
    transcript.append_big_int(proof.first_remainder);
    transcript.append_big_int(proof.second_remainder);
    transcript.append_group_element(proof.first_blinding);
    transcript.append_group_element(proof.second_blinding);
    transcript.append_group_element(proof.product_blinding);
    transcript.append_group_element(proof.first_randomizer_proof.commitment);
    const BigInt c1 = transcript.challenge_big_int(challenge_bound(params));
    transcript.begin_round(4U);
    transcript.append_big_int(proof.first_randomizer_proof.response);
    transcript.append_group_element(proof.first_coefficient_proof.commitment);
    const BigInt c2 = transcript.challenge_big_int(challenge_bound(params));
    transcript.begin_round(5U);
    transcript.append_big_int(proof.first_coefficient_proof.response);
    transcript.append_group_element(proof.second_randomizer_proof.commitment);
    const BigInt c3 = transcript.challenge_big_int(challenge_bound(params));
    transcript.begin_round(6U);
    transcript.append_big_int(proof.second_randomizer_proof.response);
    transcript.append_group_element(proof.second_coefficient_proof.commitment);
    const BigInt c4 = transcript.challenge_big_int(challenge_bound(params));
    transcript.begin_round(7U);
    transcript.append_big_int(proof.second_coefficient_proof.response);
    transcript.append_group_element(proof.product_randomizer_proof.commitment);
    const BigInt c5 = transcript.challenge_big_int(challenge_bound(params));
    transcript.begin_round(8U);
    transcript.append_big_int(proof.product_randomizer_proof.response);
    transcript.append_group_element(proof.product_coefficient_proof.commitment);
    const BigInt c6 = transcript.challenge_big_int(challenge_bound(params));
    const auto valid = [&](const RsaGroupElement& base,
                           const RsaGroupElement& output,
                           const BigInt& proof_bound,
                           const bounded_dl::Proof& p,
                           const BigInt& challenge) {
        if (absolute(p.response) >
            security_power(params, 2U) * proof_bound) {
            return false;
        }
        const RsaGroupElement actual = pow_signed(base, p.response);
        const RsaGroupElement expected =
            p.commitment.mul(output.pow(challenge));
        return actual.has_same_group(expected) &&
               actual.value() == expected.value();
    };
    const bool proofs_valid =
        valid(first, proof.first_blinding, linear_randomizer_bound,
              proof.first_randomizer_proof, c1) &&
        valid(proof.first_mask, proof.first_blinding, coefficient_bound,
              proof.first_coefficient_proof, c2) &&
        valid(second, proof.second_blinding, linear_randomizer_bound,
              proof.second_randomizer_proof, c3) &&
        valid(proof.second_mask, proof.second_blinding, coefficient_bound,
              proof.second_coefficient_proof, c4) &&
        valid(result, proof.product_blinding, product_randomizer_bound,
              proof.product_randomizer_proof, c5) &&
        valid(proof.product_mask, proof.product_blinding,
              coefficient_bound, proof.product_coefficient_proof, c6);
    if (!proofs_valid) {
        return false;
    }
    transcript.begin_round(9U);
    transcript.append_big_int(proof.product_coefficient_proof.response);
    transcript.finish_subprotocol();
    return true;
}

StrongWitnessIndistinguishableProof prove_swi(
    const PublicParams& params, const RsaGroupElement& first,
    const RsaGroupElement& second, const RsaGroupElement& result,
    const BigInt& bound, const BigInt& first_coefficient,
    const BigInt& second_coefficient, const BigInt& product_coefficient,
    const BigInt& first_hidden_exponent,
    const BigInt& second_hidden_exponent,
    Transcript& transcript,
    TranscriptContext context
) {
    const BigInt product_hidden_exponent =
        first_hidden_exponent * second_hidden_exponent;
    const std::array<RsaGroupPowTask, 3U> hidden_tasks{{
        {&params.generator, &first_hidden_exponent},
        {&params.generator, &second_hidden_exponent},
        {&params.generator, &product_hidden_exponent}}};
    std::vector<RsaGroupElement> hidden_powers = pow_batch(hidden_tasks);
    return prove_swi(
        params, first, second, result, bound, first_coefficient,
        second_coefficient, product_coefficient, first_hidden_exponent,
        second_hidden_exponent, hidden_powers[0], hidden_powers[1],
        hidden_powers[2], transcript, context);
}

StrongWitnessIndistinguishableProof prove_swi(
    const PublicParams& params, const RsaGroupElement& first,
    const RsaGroupElement& second, const RsaGroupElement& result,
    const BigInt& bound, const BigInt& first_coefficient,
    const BigInt& second_coefficient, const BigInt& product_coefficient,
    const BigInt& first_hidden_exponent,
    const BigInt& second_hidden_exponent,
    const RsaGroupElement& first_hidden_power,
    const RsaGroupElement& second_hidden_power,
    const RsaGroupElement& product_hidden_power,
    Transcript& transcript,
    TranscriptContext context
) {
    if (!first_hidden_power.has_same_group(params.generator) ||
        !second_hidden_power.has_same_group(params.generator) ||
        !product_hidden_power.has_same_group(params.generator)) {
        throw std::invalid_argument(
            "pseudo_ddh::prove_swi: cached hidden power group mismatch.");
    }
    // Marten Fig. 3, step 1: r1,r2 are sampled from [2^(2 lambda) B].
    const BigInt randomizer_upper =
        security_power(params, 2U) *
        params.order_bound;
    const BigInt first_randomizer = sample_nonzero_less_than(
        randomizer_upper, "pseudo_ddh::prove_swi");
    const BigInt second_randomizer = sample_nonzero_less_than(
        randomizer_upper, "pseudo_ddh::prove_swi");
    const RsaGroupElement& g = params.generator;
    const BigInt& order_bound = params.order_bound;
    const BigInt product_input_bound =
        security_power(params, 1U) * order_bound * bound * bound;
    const BigInt product_base_bound =
        security_power(params, 1U) * order_bound * bound;
    const BigInt first_randomizer_magnitude =
        security_power(params, 1U) *
        product_input_bound * BigInt(2U);
    const BigInt second_randomizer_magnitude =
        security_power(params, 1U) *
        product_base_bound * BigInt(2U);
    const BigInt first_interval =
        first_randomizer_magnitude * BigInt(2U) + BigInt(1U);
    const BigInt second_interval =
        second_randomizer_magnitude * BigInt(2U) + BigInt(1U);
    BigInt first_attempt_randomizer =
        random_bigint_less_than(first_interval) -
        first_randomizer_magnitude;
    BigInt second_attempt_randomizer =
        random_bigint_less_than(second_interval) -
        second_randomizer_magnitude;
    const BigInt cross_exponent =
        first_randomizer * second_coefficient;
    const BigInt product_commitment_exponent =
        first_coefficient * second_coefficient;
    const std::array<RsaGroupPowTask, 5U> commitment_tasks{{
        {&g, &first_randomizer},
        {&g, &second_randomizer},
        {&second_hidden_power, &cross_exponent},
        {&product_hidden_power, &product_commitment_exponent},
        {&result, &first_attempt_randomizer}}};
    std::vector<RsaGroupElement> commitments =
        pow_signed_batch(commitment_tasks);
    const RsaGroupElement& first_commitment = commitments[0];
    const RsaGroupElement& second_commitment = commitments[1];
    const RsaGroupElement& cross_commitment = commitments[2];
    const RsaGroupElement& product_base = commitments[3];
    BoundedDlAttempt prepared_first_attempt{
        std::move(first_attempt_randomizer),
        std::move(commitments[4])};

    transcript.begin_subprotocol("swi-pseudo-ddh", context);
    append_public_params(transcript, params);
    transcript.append_group_element(first);
    transcript.append_group_element(second);
    transcript.append_group_element(result);
    transcript.append_big_int(bound);
    transcript.begin_round(1U);
    transcript.append_group_element(first_commitment);
    transcript.append_group_element(second_commitment);
    transcript.append_group_element(cross_commitment);
    transcript.append_group_element(product_base);
    const BigInt first_prime = transcript.challenge_prime(
        std::max<std::size_t>(2U, params.security_parameter));
    transcript.begin_round(2U);
    const BigInt second_prime = transcript.challenge_prime(
        std::max<std::size_t>(2U, params.security_parameter));
    transcript.begin_round(3U);
    const BigInt first_challenge =
        transcript.challenge_big_int(challenge_bound(params));
    transcript.begin_round(4U);
    const BigInt second_challenge =
        transcript.challenge_big_int(challenge_bound(params));

    EuclideanDivision first_division = divide_euclidean(
        first_challenge * first_coefficient * first_hidden_exponent +
            first_randomizer,
        first_prime);
    EuclideanDivision second_division = divide_euclidean(
        second_challenge * second_coefficient * second_hidden_exponent +
            second_randomizer,
        second_prime);
    const BigInt blinding_upper =
        security_power(params, 1U) * order_bound;
    const BigInt product_blinder = sample_nonzero_less_than(
        blinding_upper, "pseudo_ddh::prove_swi");
    const BigInt product_input_exponent =
        first_coefficient * second_coefficient * product_blinder;
    const BigInt product_base_exponent =
        product_coefficient * product_blinder;
    const std::array<RsaGroupPowTask, 5U> quotient_tasks{{
        {&g, &first_division.quotient},
        {&second, &first_division.quotient},
        {&g, &second_division.quotient},
        {&result, &product_input_exponent},
        {&product_base, &second_attempt_randomizer}}};
    std::vector<RsaGroupElement> quotient_powers =
        pow_signed_batch(quotient_tasks);
    const RsaGroupElement& first_quotient_power = quotient_powers[0];
    const RsaGroupElement& cross_quotient_power = quotient_powers[1];
    const RsaGroupElement& second_quotient_power = quotient_powers[2];
    const RsaGroupElement& product_blinding = quotient_powers[3];
    BoundedDlAttempt prepared_second_attempt{
        std::move(second_attempt_randomizer),
        std::move(quotient_powers[4])};
    const Transcript prefix = transcript;
    std::optional<RsaGroupElement> first_base_inverse;
    std::optional<RsaGroupElement> second_base_inverse;
    for (std::size_t first_attempt = 0;
         first_attempt < 1024U; ++first_attempt) {
        const BoundedDlAttempt p1 = first_attempt == 0U
            ? std::move(prepared_first_attempt)
            : begin_bounded_dl_with_aborts(
                  result, first_randomizer_magnitude, first_base_inverse);
        Transcript trial = prefix;
        trial.begin_round(5U);
        trial.append_group_element(first_quotient_power);
        trial.append_group_element(cross_quotient_power);
        trial.append_group_element(second_quotient_power);
        trial.append_big_int(first_division.remainder);
        trial.append_big_int(second_division.remainder);
        trial.append_group_element(product_blinding);
        trial.append_group_element(p1.commitment);
        const BigInt c1 = trial.challenge_big_int(challenge_bound(params));
        auto q1 = finish_bounded_dl(p1, c1, product_input_exponent,
                                    product_input_bound, params, true);
        if (!q1) {
            continue;
        }

        // The two bounded-DL instances in Marten are independent. Once the
        // first response is accepted, keep it and resample only the second
        // commitment instead of discarding both modular exponentiations.
        const Transcript second_prefix = trial;
        for (std::size_t second_attempt = 0;
             second_attempt < 1024U; ++second_attempt) {
            const BoundedDlAttempt p2 = second_attempt == 0U
                ? std::move(prepared_second_attempt)
                : begin_bounded_dl_with_aborts(
                      product_base, second_randomizer_magnitude,
                      second_base_inverse);
            Transcript second_trial = second_prefix;
            second_trial.begin_round(6U);
            second_trial.append_big_int(q1->response);
            second_trial.append_group_element(p2.commitment);
            const BigInt c2 = second_trial.challenge_big_int(
                challenge_bound(params));
            auto q2 = finish_bounded_dl(
                p2, c2, product_base_exponent,
                product_base_bound, params, true);
            if (!q2) {
                continue;
            }
            second_trial.begin_round(7U);
            second_trial.append_big_int(q2->response);
            second_trial.finish_subprotocol();
            transcript = std::move(second_trial);
            return StrongWitnessIndistinguishableProof{
                first_commitment, second_commitment, cross_commitment,
                product_base, first_quotient_power, cross_quotient_power,
                second_quotient_power, first_division.remainder,
                second_division.remainder, product_blinding, *q1, *q2};
        }
        throw std::runtime_error(
            "pseudo_ddh::prove_swi: second bounded-DL response "
            "rejection sampling failed.");
    }
    throw std::runtime_error(
        "pseudo_ddh::prove_swi: response rejection sampling failed.");
}

bool verify_swi(const PublicParams& params,
                const RsaGroupElement& first,
                const RsaGroupElement& second,
                const RsaGroupElement& result,
                const BigInt& bound,
                const StrongWitnessIndistinguishableProof& proof,
                Transcript& transcript,
                TranscriptContext context) {
    if (!is_positive(bound) ||
        !first.has_same_group(params.generator) ||
        !second.has_same_group(params.generator) ||
        !result.has_same_group(params.generator) ||
        !proof.first_commitment.has_same_group(params.generator) ||
        !proof.second_commitment.has_same_group(params.generator) ||
        !proof.cross_commitment.has_same_group(params.generator) ||
        !proof.product_base.has_same_group(params.generator) ||
        !proof.first_quotient_power.has_same_group(params.generator) ||
        !proof.cross_quotient_power.has_same_group(params.generator) ||
        !proof.second_quotient_power.has_same_group(params.generator) ||
        !proof.product_blinding.has_same_group(params.generator) ||
        proof.product_blinding.is_identity() ||
        !proof.product_input_proof.commitment.has_same_group(
            params.generator) ||
        !proof.product_base_proof.commitment.has_same_group(
            params.generator)) {
        return false;
    }

    transcript.begin_subprotocol("swi-pseudo-ddh", context);
    append_public_params(transcript, params);
    transcript.append_group_element(first);
    transcript.append_group_element(second);
    transcript.append_group_element(result);
    transcript.append_big_int(bound);
    transcript.begin_round(1U);
    transcript.append_group_element(proof.first_commitment);
    transcript.append_group_element(proof.second_commitment);
    transcript.append_group_element(proof.cross_commitment);
    transcript.append_group_element(proof.product_base);
    const BigInt first_prime = transcript.challenge_prime(
        std::max<std::size_t>(2U, params.security_parameter));
    transcript.begin_round(2U);
    const BigInt second_prime = transcript.challenge_prime(
        std::max<std::size_t>(2U, params.security_parameter));
    transcript.begin_round(3U);
    const BigInt first_challenge =
        transcript.challenge_big_int(challenge_bound(params));
    transcript.begin_round(4U);
    const BigInt second_challenge =
        transcript.challenge_big_int(challenge_bound(params));
    if (!proof.first_remainder.is_non_negative() ||
        proof.first_remainder >= first_prime ||
        !proof.second_remainder.is_non_negative() ||
        proof.second_remainder >= second_prime) {
        return false;
    }

    const RsaGroupElement& g = params.generator;
    const RsaGroupElement first_left =
        proof.first_quotient_power.pow_mul(
            first_prime, g, proof.first_remainder);
    const RsaGroupElement first_right =
        first.pow(first_challenge).mul(proof.first_commitment);
    const RsaGroupElement cross_left =
        proof.cross_quotient_power.pow_mul(
            first_prime, second, proof.first_remainder);
    const RsaGroupElement cross_right =
        proof.product_base.pow(first_challenge).mul(
            proof.cross_commitment);
    const RsaGroupElement second_left =
        proof.second_quotient_power.pow_mul(
            second_prime, g, proof.second_remainder);
    const RsaGroupElement second_right =
        second.pow(second_challenge).mul(proof.second_commitment);
    if (!first_left.has_same_group(first_right) ||
        first_left.value() != first_right.value() ||
        !cross_left.has_same_group(cross_right) ||
        cross_left.value() != cross_right.value() ||
        !second_left.has_same_group(second_right) ||
        second_left.value() != second_right.value()) {
        return false;
    }

    const BigInt& order_bound = params.order_bound;
    const BigInt product_input_bound =
        security_power(params, 1U) * order_bound * bound * bound;
    const BigInt product_base_bound =
        security_power(params, 1U) * order_bound * bound;
    transcript.begin_round(5U);
    transcript.append_group_element(proof.first_quotient_power);
    transcript.append_group_element(proof.cross_quotient_power);
    transcript.append_group_element(proof.second_quotient_power);
    transcript.append_big_int(proof.first_remainder);
    transcript.append_big_int(proof.second_remainder);
    transcript.append_group_element(proof.product_blinding);
    transcript.append_group_element(proof.product_input_proof.commitment);
    const BigInt c1 = transcript.challenge_big_int(challenge_bound(params));
    transcript.begin_round(6U);
    transcript.append_big_int(proof.product_input_proof.response);
    transcript.append_group_element(proof.product_base_proof.commitment);
    const BigInt c2 = transcript.challenge_big_int(challenge_bound(params));
    const auto valid = [&](const RsaGroupElement& base,
                           const BigInt& proof_bound,
                           const bounded_dl::Proof& p,
                           const BigInt& challenge) {
        const BigInt response_bound =
            security_power(params, 1U) * proof_bound;
        if (absolute(p.response) > response_bound) {
            return false;
        }
        const RsaGroupElement actual = pow_signed(base, p.response);
        const RsaGroupElement expected =
            p.commitment.mul(proof.product_blinding.pow(challenge));
        return actual.has_same_group(expected) &&
               actual.value() == expected.value();
    };
    const bool proofs_valid =
        valid(result, product_input_bound,
              proof.product_input_proof, c1) &&
        valid(proof.product_base, product_base_bound,
              proof.product_base_proof, c2);
    if (!proofs_valid) {
        return false;
    }
    transcript.begin_round(7U);
    transcript.append_big_int(proof.product_base_proof.response);
    transcript.finish_subprotocol();
    return true;
}

} // namespace pseudo_ddh

} // namespace zkfedb::basic_protocols
