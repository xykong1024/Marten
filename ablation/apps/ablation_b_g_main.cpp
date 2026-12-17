#include "runner.hpp"
#include "persistent_state.hpp"

#include "zkfedb/ablation_size.hpp"
#include "zkfedb/schemes/marten_g_legacy.hpp"

int main(int argc, char** argv) {
    try {
        const zkfedb::apps::Inputs inputs =
            zkfedb::apps::read_inputs(argc, argv);
        zkfedb::apps::print_inputs(inputs);
        const auto state_dir = zkfedb::apps::persistent_state_directory();
        zkfedb::apps::configure_persistent_hprime_cache(state_dir);
        const zkfedb::PublicParams params =
            zkfedb::apps::fixed_public_params(state_dir, "zd-zks");
        const zkfedb::CircuitTransformation transformed =
            zkfedb::circuit_transform::marten_g(inputs.circuit);

        zkfedb::schemes::marten_g_legacy::CommitmentResult committed;
        zkfedb::schemes::marten_g_legacy::Proof proof;
        bool accepted = false;
        zkfedb::apps::print_time("commit",
            zkfedb::apps::elapsed_milliseconds([&] {
                committed = zkfedb::schemes::marten_g_legacy::commit(
                    params, inputs.lengths, inputs.database);
            }));
        std::cout << "commitment_size_bytes="
                  << zkfedb::commitment_size_bytes(committed.commitment)
                  << '\n';
        zkfedb::reset_batch_pow_statistics();
        zkfedb::apps::print_time("prove",
            zkfedb::apps::elapsed_milliseconds([&] {
                proof = zkfedb::schemes::marten_g_legacy::prove(
                    params, committed.commitment,
                    committed.open_information, transformed,
                    inputs.expected_output);
            }));
        const zkfedb::BatchPowStatistics batch_stats =
            zkfedb::batch_pow_statistics();
        std::cout << "prove_avx512_batches="
                  << batch_stats.avx512_batches << '\n'
                  << "prove_scalar_batch_fallbacks="
                  << batch_stats.scalar_batches << '\n';
        std::cout << "proof_size_bytes="
                  << zkfedb::proof_size_bytes(proof) << '\n';
        zkfedb::apps::print_time("verify",
            zkfedb::apps::elapsed_milliseconds([&] {
                accepted = zkfedb::schemes::marten_g_legacy::verify(
                    params, committed.commitment, transformed,
                    inputs.expected_output, proof);
            }));
        std::cout << "accepted=" << std::boolalpha << accepted << '\n';
        return accepted ? 0 : 1;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 2;
    }
}
