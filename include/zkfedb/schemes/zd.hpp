#pragma once

#include <cstddef>
#include <vector>

#include "zkfedb/basic_protocols/set_operations.hpp"
#include "zkfedb/basic_protocols/zk_edb.hpp"
#include "zkfedb/basic_protocols/zks.hpp"
#include "zkfedb/circuit.hpp"
#include "zkfedb/database.hpp"

namespace zkfedb::schemes::zd {

// ZD23 Fig. 12 runs ZK-EDB.Setup and SO.Setup independently. Keeping both
// parameter sets distinct also prevents accidental cross-protocol elements.
struct PublicParams {
    ::zkfedb::PublicParams database;
    ::zkfedb::PublicParams set_operations;
};

struct SetupTrapdoor {
    ::zkfedb::SetupTrapdoor database;
    ::zkfedb::SetupTrapdoor set_operations;
};

struct SetupResult {
    PublicParams public_params;
    SetupTrapdoor trapdoor;
};

// Public commitment C in ZD23, Fig. 12. Input-set commitments are stored as
// S_1^0,S_1^1,...,S_L^0,S_L^1, where L is the x||v record length.
struct Commitment {
    std::size_t key_bit_length = 0;
    std::size_t value_bit_length = 0;
    basic_protocols::zk_edb::Commitment database;
    std::vector<basic_protocols::zks::Commitment> input_sets;
};

// Private opening information tau. It is retained by the prover and is never
// passed to Verify.
struct OpenInformation {
    basic_protocols::zk_edb::OpenInformation database;
    std::vector<basic_protocols::zks::OpenInformation> input_sets;
};

struct CommitmentResult {
    Commitment commitment;
    OpenInformation open_information;
};

struct InputBitBatchProof {
    basic_protocols::zks::BatchProof zero_members;
    basic_protocols::zks::BatchProof zero_non_members;
    basic_protocols::zks::BatchProof one_members;
    basic_protocols::zks::BatchProof one_non_members;
};

struct Proof {
    basic_protocols::set_operations::so::Proof set_operation;
    basic_protocols::zk_edb::BatchProof database_lookup;
    std::vector<InputBitBatchProof> input_bits;
};

SetupResult setup(const RsaGroupSetupConfig& config,
                  const DatabaseRecordLengths& lengths);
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

} // namespace zkfedb::schemes::zd
