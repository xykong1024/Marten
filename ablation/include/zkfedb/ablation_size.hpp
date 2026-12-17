#pragma once

#include "zkfedb/communication_size.hpp"
#include "zkfedb/schemes/marten_g_legacy.hpp"
#include "zkfedb/schemes/marten_m_legacy.hpp"

namespace zkfedb {

std::size_t commitment_size_bytes(
    const schemes::marten_m_legacy::Commitment& commitment);
std::size_t proof_size_bytes(const schemes::marten_m_legacy::Proof& proof);

std::size_t commitment_size_bytes(
    const schemes::marten_g_legacy::Commitment& commitment);
std::size_t proof_size_bytes(const schemes::marten_g_legacy::Proof& proof);

} // namespace zkfedb
