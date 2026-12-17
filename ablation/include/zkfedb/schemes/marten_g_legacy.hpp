#pragma once

#include <cstddef>
#include <vector>

#include "zkfedb/basic_protocols/set_operations.hpp"
#include "zkfedb/basic_protocols/zks.hpp"
#include "zkfedb/circuit.hpp"
#include "zkfedb/database.hpp"

namespace zkfedb::schemes::marten_g_legacy {

// Ablation B: the Marten representation with original ZD23 ZKS-SO.
// Marten Fig. 9 adds C_SD to the 1-set commitments used by Marten-M.
struct Commitment {
    std::size_t key_bit_length = 0;
    std::size_t value_bit_length = 0;
    std::vector<basic_protocols::zks::Commitment> input_one_sets;
    basic_protocols::zks::Commitment database_key_set;
};

struct OpenInformation {
    std::vector<basic_protocols::zks::OpenInformation> input_one_sets;
    basic_protocols::zks::OpenInformation database_key_set;
};

struct CommitmentResult {
    Commitment commitment;
    OpenInformation open_information;
};

struct InputBatchProof {
    basic_protocols::zks::BatchProof members;
    basic_protocols::zks::BatchProof non_members;
};

struct Proof {
    basic_protocols::set_operations::so::Proof set_operation;
    basic_protocols::zks::BatchProof output_keys_in_database;
    std::vector<InputBatchProof> input_bits;
};

SetupResult setup(const RsaGroupSetupConfig& config);
CommitmentResult commit(const PublicParams& params,
                        const DatabaseRecordLengths& lengths,
                        const Database& database);
Proof prove(const PublicParams& params,
            const Commitment& commitment,
            const OpenInformation& open_information,
            const CircuitTransformation& circuit,
            const Database& output_database);
bool verify(const PublicParams& params,
            const Commitment& commitment,
            const CircuitTransformation& circuit,
            const Database& output_database,
            const Proof& proof);

} // namespace zkfedb::schemes::marten_g_legacy
