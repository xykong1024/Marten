#pragma once

#include "zkfedb/transcript.hpp"

namespace zkfedb::basic_protocols {

namespace poke {
struct Proof {
    RsaGroupElement exponent_commitment;
    RsaGroupElement quotient_power;
    RsaGroupElement generator_quotient_power;
    BigInt remainder;
};
Proof prove(const PublicParams& params, const RsaGroupElement& base,
            const RsaGroupElement& result, const BigInt& exponent,
            Transcript& transcript, TranscriptContext context);
bool verify(const PublicParams& params, const RsaGroupElement& base,
            const RsaGroupElement& result, const Proof& proof,
            Transcript& transcript, TranscriptContext context);
}

namespace dl {
struct Proof {
    RsaGroupElement commitment;
    RsaGroupElement response_power;
    poke::Proof response_proof;
};
Proof prove(const PublicParams& params, const RsaGroupElement& base,
            const RsaGroupElement& result, const BigInt& exponent,
            Transcript& transcript, TranscriptContext context);
bool verify(const PublicParams& params, const RsaGroupElement& base,
            const RsaGroupElement& result, const Proof& proof,
            Transcript& transcript, TranscriptContext context);
}

namespace dl_two {
struct Proof {
    RsaGroupElement commitment;
    RsaGroupElement first_response_power;
    RsaGroupElement second_response_power;
    poke::Proof first_response_proof;
    poke::Proof second_response_proof;
};
Proof prove(const PublicParams& params, const RsaGroupElement& first_base,
            const RsaGroupElement& second_base, const RsaGroupElement& result,
            const BigInt& first_exponent, const BigInt& second_exponent,
            Transcript& transcript, TranscriptContext context);
bool verify(const PublicParams& params, const RsaGroupElement& first_base,
            const RsaGroupElement& second_base, const RsaGroupElement& result,
            const Proof& proof, Transcript& transcript,
            TranscriptContext context);
}

namespace bounded_dl {
// ZD23, Fig. 2: Protocol ZKboundedDL.
struct Proof {
    RsaGroupElement commitment;
    BigInt response;
};
Proof prove(const PublicParams& params, const RsaGroupElement& base,
            const RsaGroupElement& result, const BigInt& bound,
            const BigInt& exponent, Transcript& transcript,
            TranscriptContext context);
bool verify(const PublicParams& params, const RsaGroupElement& base,
            const RsaGroupElement& result, const BigInt& bound,
            const Proof& proof, Transcript& transcript,
            TranscriptContext context);

// Marten's Fiat-Shamir-with-aborts bounded-DL protocol. It samples r from
// [-2^(lambda+1)T, 2^(lambda+1)T] and accepts only
// s in [-2^lambda T, 2^lambda T].
Proof prove_with_aborts(const PublicParams& params,
                        const RsaGroupElement& base,
                        const RsaGroupElement& result,
                        const BigInt& bound,
                        const BigInt& exponent,
                        Transcript& transcript,
                        TranscriptContext context);
bool verify_with_aborts(const PublicParams& params,
                        const RsaGroupElement& base,
                        const RsaGroupElement& result,
                        const BigInt& bound,
                        const Proof& proof,
                        Transcript& transcript,
                        TranscriptContext context);
}

namespace poe {
// Proof of exponentiation with a Fiat-Shamir-derived prime challenge.
struct Proof {
    RsaGroupElement quotient_power;
};
Proof prove(const PublicParams& params, const RsaGroupElement& base,
            const RsaGroupElement& result, const BigInt& exponent,
            Transcript& transcript, TranscriptContext context);
bool verify(const PublicParams& params, const RsaGroupElement& base,
            const RsaGroupElement& result, const BigInt& exponent,
            const Proof& proof, Transcript& transcript,
            TranscriptContext context);
}

namespace coprime {
// ZD23, Fig. 6: Protocol ZKcoprime.
struct Proof {
    RsaGroupElement randomized_gcd;
    bounded_dl::Proof gcd_bound_proof;
    dl_two::Proof bezout_relation;
};
Proof prove(const PublicParams& params, const RsaGroupElement& first,
            const RsaGroupElement& second, const BigInt& bound,
            const BigInt& first_exponent, const BigInt& second_exponent,
            Transcript& transcript, TranscriptContext context);
bool verify(const PublicParams& params, const RsaGroupElement& first,
            const RsaGroupElement& second, const BigInt& bound,
            const Proof& proof, Transcript& transcript,
            TranscriptContext context);

// Marten uses Fig. 11 inside its reused coprime protocol.
Proof prove_with_aborts(const PublicParams& params,
                        const RsaGroupElement& first,
                        const RsaGroupElement& second,
                        const BigInt& bound,
                        const BigInt& first_exponent,
                        const BigInt& second_exponent,
                        Transcript& transcript,
                        TranscriptContext context);
bool verify_with_aborts(const PublicParams& params,
                        const RsaGroupElement& first,
                        const RsaGroupElement& second,
                        const BigInt& bound,
                        const Proof& proof,
                        Transcript& transcript,
                        TranscriptContext context);
}

namespace pseudo_ddh {
// ZD23, Fig. 7: Protocol ZKpseudo-DDH.
struct Proof {
    RsaGroupElement first_mask;
    RsaGroupElement second_mask;
    RsaGroupElement product_mask;
    RsaGroupElement first_quotient_power;
    RsaGroupElement cross_quotient_power;
    RsaGroupElement second_quotient_power;
    BigInt first_remainder;
    BigInt second_remainder;
    RsaGroupElement first_blinding;
    RsaGroupElement second_blinding;
    RsaGroupElement product_blinding;
    bounded_dl::Proof first_randomizer_proof;
    bounded_dl::Proof first_coefficient_proof;
    bounded_dl::Proof second_randomizer_proof;
    bounded_dl::Proof second_coefficient_proof;
    bounded_dl::Proof product_randomizer_proof;
    bounded_dl::Proof product_coefficient_proof;
};

// Marten, Fig. 3: the cheaper sWI pseudo-DDH proof is shared by Marten-M
// and Marten-G, so its name is not tied to either final construction.
struct StrongWitnessIndistinguishableProof {
    RsaGroupElement first_commitment;
    RsaGroupElement second_commitment;
    RsaGroupElement cross_commitment;
    RsaGroupElement product_base;
    RsaGroupElement first_quotient_power;
    RsaGroupElement cross_quotient_power;
    RsaGroupElement second_quotient_power;
    BigInt first_remainder;
    BigInt second_remainder;
    RsaGroupElement product_blinding;
    bounded_dl::Proof product_input_proof;
    bounded_dl::Proof product_base_proof;
};

Proof prove(const PublicParams& params, const RsaGroupElement& first,
            const RsaGroupElement& second, const RsaGroupElement& result,
            const BigInt& bound, const BigInt& first_coefficient,
            const BigInt& second_coefficient,
            const BigInt& product_coefficient,
            const BigInt& first_hidden_exponent,
            const BigInt& second_hidden_exponent,
            Transcript& transcript, TranscriptContext context);
// Prover-only overload for callers that cached g^x, g^y and g^(xy) while
// committing. The verifier and the public proof format are unchanged.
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
            Transcript& transcript, TranscriptContext context);
StrongWitnessIndistinguishableProof prove_swi(
    const PublicParams& params, const RsaGroupElement& first,
    const RsaGroupElement& second, const RsaGroupElement& result,
    const BigInt& bound, const BigInt& first_coefficient,
    const BigInt& second_coefficient, const BigInt& product_coefficient,
    const BigInt& first_hidden_exponent,
    const BigInt& second_hidden_exponent,
    Transcript& transcript, TranscriptContext context);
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
    Transcript& transcript, TranscriptContext context);
bool verify(const PublicParams& params, const RsaGroupElement& first,
            const RsaGroupElement& second, const RsaGroupElement& result,
            const BigInt& bound, const Proof& proof,
            Transcript& transcript, TranscriptContext context);
bool verify_swi(const PublicParams& params,
                const RsaGroupElement& first,
                const RsaGroupElement& second,
                const RsaGroupElement& result, const BigInt& bound,
                const StrongWitnessIndistinguishableProof& proof,
                Transcript& transcript, TranscriptContext context);
}

} // namespace zkfedb::basic_protocols
