#include "persistent_state.hpp"
#include "runner.hpp"
#include "zkfedb/basic_protocols/zk_edb.hpp"
#include "zkfedb/basic_protocols/zks.hpp"

#include <algorithm>
#include <atomic>
#include <future>
#include <iostream>
#include <set>
#include <string>
#include <tuple>
#include <vector>

namespace {
namespace zks = zkfedb::basic_protocols::zks;
namespace edb = zkfedb::basic_protocols::zk_edb;
using Task = std::tuple<std::string, std::size_t, std::string>;

// Both ZKS profiles are parameterized by the SAME set group. Unlike the
// main experiments, C does not use the marten-m or marten-g setup file.
std::set<Task> tasks_for(int argc, char** argv, bool list_only) {
    const auto state = zkfedb::apps::persistent_state_directory();
    if (list_only) {
        for (const auto* name : {"zd-zks-rsa-public-v1.txt", "zd-zk-edb-rsa-public-v1.txt"}) {
            if (!std::filesystem::is_regular_file(state / name))
                throw std::runtime_error("Missing parameters: " + (state / name).string());
        }
    }
    const auto sets = zkfedb::apps::fixed_public_params(state, "zd-zks");
    const auto db = zkfedb::apps::fixed_public_params(state, "zd-zk-edb");
    const auto old_bits = zks::hprime_bits(sets, zks::PrimeProfile::zd23);
    const auto new_bits = zks::hprime_bits(sets, zks::PrimeProfile::marten);
    std::set<Task> tasks;
    for (int i = 2; i < argc; ++i) {
        const auto lengths = zkfedb::apps::infer_record_lengths(argv[i]);
        const auto data = zkfedb::read_database(argv[i], lengths);
        static_cast<void>(zkfedb::validate_database(data, lengths));
        const auto db_bits = edb::hprime_bits(db, lengths);
        for (const auto& row : data) {
            tasks.emplace("zk-edb/zd23/v1", db_bits, row.key);
            tasks.emplace("zks/zd23/v1", old_bits, row.key);
            tasks.emplace("zks/marten/v1", new_bits, row.key);
        }
    }
    return tasks;
}
} // namespace

int main(int argc, char** argv) {
    try {
        if (argc < 3)
            throw std::invalid_argument("usage: ablation_prewarm <threads|--keys> <database>...");
        const bool list_only = std::string(argv[1]) == "--keys";
        const auto threads = list_only ? 0U : zkfedb::apps::parse_bit_length(argv[1], "threads");
        const auto unique = tasks_for(argc, argv, list_only);
        if (list_only) {
            for (const auto& [domain, bits, key] : unique)
                std::cout << domain << '\t' << bits << '\t' << key << '\n';
            return 0;
        }
        zkfedb::apps::configure_persistent_hprime_cache(zkfedb::apps::persistent_state_directory());
        const std::vector<Task> tasks(unique.begin(), unique.end());
        std::atomic<std::size_t> next{0}, done{0};
        std::vector<std::future<void>> workers;
        std::cout << "Preparing " << tasks.size() << " distinct Hprime entries" << std::endl;
        for (std::size_t i = 0; i < std::min(threads, tasks.size()); ++i) {
            workers.push_back(std::async(std::launch::async, [&] {
                for (;;) {
                    const auto index = next.fetch_add(1);
                    if (index >= tasks.size()) break;
                    const auto& [domain, bits, key] = tasks[index];
                    static_cast<void>(zkfedb::hash_to_prime(key, bits, domain));
                    const auto n = ++done;
                    if (n % 25 == 0 || n == tasks.size())
                        std::cout << "Hprime: " + std::to_string(n) + "/" +
                                     std::to_string(tasks.size()) + "\n" << std::flush;
                }
            }));
        }
        for (auto& worker : workers) worker.get();
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
