#include "persistent_state.hpp"
#include "zkfedb/ablation_size.hpp"
#include "zkfedb/schemes/marten_m_legacy.hpp"
#include "zkfedb/schemes/marten_g_legacy.hpp"

#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <type_traits>
#include <variant>

namespace {
namespace bm = zkfedb::schemes::marten_m_legacy;
namespace bg = zkfedb::schemes::marten_g_legacy;
namespace cm = zkfedb::schemes::marten_m;
namespace cg = zkfedb::schemes::marten_g;
namespace so = zkfedb::basic_protocols::set_operations;
namespace zks = zkfedb::basic_protocols::zks;

static_assert(std::is_same_v<decltype(bm::Proof::set_operation), so::so::Proof>);
static_assert(std::is_same_v<decltype(bg::Proof::set_operation), so::so::Proof>);
static_assert(std::variant_size_v<so::so::GateProof> == 3);

void require(bool ok, const std::string& why) {
    if (!ok) throw std::runtime_error(why);
}

template<class Commit, class Prove, class Verify>
void check_scheme(const std::string& label, const zkfedb::PublicParams& params,
                  const zkfedb::DatabaseRecordLengths& lengths,
                  const zkfedb::Database& database,
                  const zkfedb::CircuitTransformation& transformed,
                  const zkfedb::Database& output, zks::PrimeProfile profile,
                  Commit commit, Prove prove, Verify verify) {
    auto committed = commit(params, lengths, database);
    require(committed.commitment.input_one_sets.size() == lengths.record_bit_length(),
            label + ": changed input representation");
    for (const auto& input : committed.commitment.input_one_sets)
        require(input.prime_profile == profile, label + ": wrong prime profile");
    auto proof = prove(params, committed.commitment, committed.open_information,
                       transformed, output);
    require(verify(params, committed.commitment, transformed, output, proof),
            label + ": valid proof rejected");
    require(zkfedb::commitment_size_bytes(committed.commitment) > 0 &&
            zkfedb::proof_size_bytes(proof) > 0, label + ": invalid payload count");
    std::size_t input_commitments = lengths.record_bit_length();
    if constexpr (requires { committed.commitment.database_key_set; })
        ++input_commitments;
    require(zkfedb::commitment_size_bytes(committed.commitment) ==
            input_commitments * params.generator.to_bytes().size(),
            label + ": commitment size does not match the new representation");
    auto corrupted = proof;
    corrupted.set_operation.gate_commitments.front().value = params.generator;
    require(!verify(params, committed.commitment, transformed, output, corrupted),
            label + ": changed gate commitment accepted");
    if (!output.empty()) {
        auto wrong_output = output;
        wrong_output.front().value.front() =
            wrong_output.front().value.front() == '0' ? '1' : '0';
        require(!verify(params, committed.commitment, transformed, wrong_output, proof),
                label + ": changed returned value accepted");
    }
    if constexpr (std::is_same_v<decltype(proof), bm::Proof> ||
                  std::is_same_v<decltype(proof), bg::Proof>) {
        auto wrong_opening = proof;
        wrong_opening.set_operation.output_open_information.randomness += zkfedb::BigInt(1U);
        require(!verify(params, committed.commitment, transformed, output, wrong_opening),
                label + ": changed old output opening accepted");
    }
    std::cout << "PASS: " << label << ", output_records=" << output.size()
              << ", proof_size_bytes=" << zkfedb::proof_size_bytes(proof) << '\n';
}

zkfedb::BooleanCircuit general_circuit(bool use_union) {
    using T = zkfedb::BooleanGateType;
    zkfedb::BooleanCircuit result;
    result.layers.resize(3);
    for (std::size_t i=0; i<6; ++i)
        result.layers[0].push_back({i, T::input, 0, 0});
    // x and NOT x: AND(x,x) carries x into the next layer.
    result.layers[1] = {{0, T::and_gate, 0, 0}, {1, T::not_gate, 0, 0}};
    result.layers[2] = {{0, use_union ? T::or_gate : T::and_gate, 0, 1}};
    return result;
}

zkfedb::BooleanCircuit double_not() {
    using T = zkfedb::BooleanGateType;
    zkfedb::BooleanCircuit result;
    result.layers.resize(3);
    for (std::size_t i=0; i<6; ++i)
        result.layers[0].push_back({i, T::input, 0, 0});
    result.layers[1] = {{0, T::not_gate, 0, 0}};
    result.layers[2] = {{0, T::not_gate, 0, 0}};
    return result;
}
}

int main(int argc, char** argv) {
    try {
        if (argc != 2) throw std::runtime_error("usage: ablation_correctness <test-data>");
        const auto state = zkfedb::apps::persistent_state_directory();
        zkfedb::apps::configure_persistent_hprime_cache(state);
        const auto params = zkfedb::apps::fixed_public_params(state, "zd-zks");
        require(params.security_parameter == 128 && params.group.modulus().get_bit_length() == 2048,
                "Correctness test requires 128-bit security and a 2048-bit RSA modulus");
        const zkfedb::DatabaseRecordLengths lengths{3,3};
        const std::filesystem::path data(argv[1]);
        const auto database = zkfedb::read_database((data/"D/binary_data3.txt").string(),lengths);
        const auto circuit = zkfedb::read_boolean_circuit(
            (data/"monotone/table/circuits/circuit3.txt").string());
        const auto transformed = zkfedb::circuit_transform::marten_m(circuit);
        const auto output = zkfedb::evaluate_database_query(circuit,database,lengths);
        check_scheme("B-M",params,lengths,database,transformed,output,zks::PrimeProfile::zd23,
                     bm::commit,bm::prove,bm::verify);
        check_scheme("C-M",params,lengths,database,transformed,output,zks::PrimeProfile::marten,
                     cm::commit,cm::prove,cm::verify);
        for (const auto& [label, f] :
             std::vector<std::pair<std::string,zkfedb::BooleanCircuit>>{
                 {"all-keys",general_circuit(true)},
                 {"empty-output",general_circuit(false)},
                 {"double-NOT",double_not()}}) {
            const auto t = zkfedb::circuit_transform::marten_g(f);
            const auto df = zkfedb::evaluate_database_query(f,database,lengths);
            if (label=="all-keys") require(df.size()==database.size(),"tautology mismatch");
            if (label=="empty-output") require(df.empty(),"contradiction mismatch");
            check_scheme("B-G/"+label,params,lengths,database,t,df,zks::PrimeProfile::zd23,
                         bg::commit,bg::prove,bg::verify);
            check_scheme("C-G/"+label,params,lengths,database,t,df,zks::PrimeProfile::marten,
                         cg::commit,cg::prove,cg::verify);
        }
        std::cout << "ABLATION_CORRECTNESS_OK=true\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "ABLATION_CORRECTNESS_FAILED: " << e.what() << '\n';
        return 1;
    }
}
