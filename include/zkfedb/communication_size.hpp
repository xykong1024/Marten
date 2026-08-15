#pragma once

#include <cstddef>

#include "zkfedb/schemes/marten_g.hpp"
#include "zkfedb/schemes/marten_m.hpp"
#include "zkfedb/schemes/zd.hpp"

namespace zkfedb {

// Returns the legacy-compatible protocol payload estimate.  It sums the
// minimal unsigned-magnitude byte length of transmitted BigInts and RSA group
// elements.  Public inputs, Fiat-Shamir-derived values, container framing,
// variant tags, length prefixes and sign metadata are intentionally excluded,
// matching the counters in the legacy Marten implementation.
std::size_t commitment_size_bytes(const schemes::zd::Commitment& commitment);
std::size_t proof_size_bytes(const schemes::zd::Proof& proof);

std::size_t commitment_size_bytes(
    const schemes::marten_m::Commitment& commitment);
std::size_t proof_size_bytes(const schemes::marten_m::Proof& proof);

std::size_t commitment_size_bytes(
    const schemes::marten_g::Commitment& commitment);
std::size_t proof_size_bytes(const schemes::marten_g::Proof& proof);

} // namespace zkfedb
