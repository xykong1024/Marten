#include "persistent_state.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <vector>

#include "zkfedb/setup.hpp"

namespace {

template <typename Function>
double elapsed_milliseconds(Function&& function) {
    const auto start = std::chrono::steady_clock::now();
    function();
    const auto finish = std::chrono::steady_clock::now();
    return std::chrono::duration<double, std::milli>(finish - start).count();
}

} // namespace

int main() {
    try {
        const auto state_dir =
            zkfedb::apps::persistent_state_directory();
        const zkfedb::PublicParams params =
            zkfedb::apps::fixed_public_params(state_dir, "marten-m");

        constexpr std::size_t lane_count = 8U;
        std::array<zkfedb::RsaGroupElement, lane_count> bases;
        std::array<zkfedb::BigInt, lane_count> exponents;
        for (std::size_t lane = 0; lane < lane_count; ++lane) {
            bases[lane] = params.generator.pow(
                zkfedb::BigInt(static_cast<std::uint64_t>(lane + 2U)));
            exponents[lane] =
                zkfedb::BigInt(static_cast<std::uint64_t>(2U * lane + 3U))
                    .lshift(static_cast<int>(4096U + lane * 257U)) +
                zkfedb::BigInt(static_cast<std::uint64_t>(lane + 1U));
        }

        std::array<zkfedb::RsaGroupPowTask, lane_count> tasks;
        for (std::size_t lane = 0; lane < lane_count; ++lane) {
            tasks[lane] = zkfedb::RsaGroupPowTask{
                &bases[lane], &exponents[lane]};
        }

        // Exclude one-time runtime-dispatch and instruction-cache setup from
        // the reported A/B timings.
        static_cast<void>(zkfedb::pow_batch(tasks));

        std::cout << "modulus_bits="
                  << params.group.modulus().get_bit_length() << '\n'
                  << "maximum_exponent_bits="
                  << exponents.back().get_bit_length() << '\n';

        bool all_match = true;
        for (const std::size_t count : {1U, 2U, 3U, 4U, 6U, 8U}) {
            const std::span<const zkfedb::RsaGroupPowTask> selected(
                tasks.data(), count);
            std::vector<zkfedb::RsaGroupElement> scalar_results;
            scalar_results.reserve(count);
            const double scalar_ms = elapsed_milliseconds([&] {
                for (std::size_t lane = 0; lane < count; ++lane) {
                    scalar_results.push_back(
                        bases[lane].pow(exponents[lane]));
                }
            });
            zkfedb::reset_batch_pow_statistics();
            std::vector<zkfedb::RsaGroupElement> batch_results;
            const double batch_ms = elapsed_milliseconds([&] {
                batch_results = zkfedb::pow_batch(selected);
            });
            bool matches = batch_results.size() == scalar_results.size();
            for (std::size_t lane = 0; matches && lane < count; ++lane) {
                matches = batch_results[lane].value() ==
                          scalar_results[lane].value();
            }
            all_match = all_match && matches;
            const zkfedb::BatchPowStatistics stats =
                zkfedb::batch_pow_statistics();
            std::cout << "lanes=" << count
                      << ",scalar_ms=" << scalar_ms
                      << ",batch_ms=" << batch_ms
                      << ",avx512_batches=" << stats.avx512_batches
                      << ",scalar_fallback_batches="
                      << stats.scalar_batches
                      << ",results_match=" << std::boolalpha << matches
                      << '\n';
        }
        return all_match ? 0 : 1;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 2;
    }
}
