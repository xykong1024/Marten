#include "persistent_state.hpp"
#include "runner.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <exception>
#include <iostream>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

#include "zkfedb/basic_protocols/zk_edb.hpp"
#include "zkfedb/basic_protocols/zks.hpp"
#include "zkfedb/database.hpp"
#include "zkfedb/setup.hpp"

namespace {

struct Task {
    std::string input;
    std::size_t bits;
    std::string domain;
};

std::size_t default_thread_count() {
    const unsigned int hardware = std::thread::hardware_concurrency();
    return std::min<std::size_t>(8U, hardware == 0U ? 2U : hardware);
}

} // namespace

int main(int argc, char** argv) {
    try {
        if (argc != 4 && argc != 5) {
            throw std::invalid_argument(
                "usage: hprime_prewarm <key-bits> <value-bits> "
                "<database> [threads]");
        }
        const zkfedb::DatabaseRecordLengths lengths{
            zkfedb::apps::parse_bit_length(argv[1], "key-bits"),
            zkfedb::apps::parse_bit_length(argv[2], "value-bits")};
        const std::size_t requested_threads = argc == 5
            ? zkfedb::apps::parse_bit_length(argv[4], "threads")
            : default_thread_count();
        const zkfedb::Database database =
            zkfedb::read_database(argv[3], lengths);
        static_cast<void>(zkfedb::validate_database(database, lengths));

        const auto state_dir = zkfedb::apps::persistent_state_directory();
        zkfedb::apps::configure_persistent_hprime_cache(state_dir);
        const zkfedb::PublicParams zd_database =
            zkfedb::apps::fixed_public_params(state_dir, "zd-zk-edb");
        const zkfedb::PublicParams zd_sets =
            zkfedb::apps::fixed_public_params(state_dir, "zd-zks");
        const zkfedb::PublicParams marten_m =
            zkfedb::apps::fixed_public_params(state_dir, "marten-m");
        const zkfedb::PublicParams marten_g =
            zkfedb::apps::fixed_public_params(state_dir, "marten-g");

        namespace zk_edb = zkfedb::basic_protocols::zk_edb;
        namespace zks = zkfedb::basic_protocols::zks;
        const std::size_t zk_edb_bits =
            zk_edb::hprime_bits(zd_database, lengths);
        const std::size_t zd_zks_bits =
            zks::hprime_bits(zd_sets, zks::PrimeProfile::zd23);
        const std::size_t marten_m_bits =
            zks::hprime_bits(marten_m, zks::PrimeProfile::marten);
        const std::size_t marten_g_bits =
            zks::hprime_bits(marten_g, zks::PrimeProfile::marten);

        std::set<std::tuple<std::string, std::size_t, std::string>> unique;
        for (const zkfedb::DatabaseEntry& entry : database) {
            unique.emplace("zk-edb/zd23/v1", zk_edb_bits, entry.key);
            unique.emplace("zks/zd23/v1", zd_zks_bits, entry.key);
            unique.emplace("zks/marten/v1", marten_m_bits, entry.key);
            unique.emplace("zks/marten/v1", marten_g_bits, entry.key);
        }

        std::vector<Task> tasks;
        tasks.reserve(unique.size());
        for (const auto& [domain, bits, input] : unique) {
            tasks.push_back(Task{input, bits, domain});
        }
        const std::size_t thread_count =
            std::min(requested_threads, std::max<std::size_t>(1U, tasks.size()));
        std::cout << "state_dir=" << state_dir.string() << '\n'
                  << "database_records=" << database.size() << '\n'
                  << "cache_entries=" << tasks.size() << '\n'
                  << "threads=" << thread_count << '\n';

        const auto start = std::chrono::steady_clock::now();
        std::atomic<std::size_t> next{0U};
        std::atomic<std::size_t> completed{0U};
        std::atomic<bool> stop{false};
        std::mutex output_mutex;
        std::mutex exception_mutex;
        std::exception_ptr first_exception;
        std::vector<std::thread> workers;
        workers.reserve(thread_count);
        for (std::size_t worker = 0; worker < thread_count; ++worker) {
            workers.emplace_back([&] {
                try {
                    while (!stop.load(std::memory_order_relaxed)) {
                        const std::size_t index =
                            next.fetch_add(1U, std::memory_order_relaxed);
                        if (index >= tasks.size()) break;
                        const Task& task = tasks[index];
                        static_cast<void>(zkfedb::hash_to_prime(
                            task.input, task.bits, task.domain));
                        const std::size_t done =
                            completed.fetch_add(1U, std::memory_order_relaxed) + 1U;
                        std::lock_guard<std::mutex> lock(output_mutex);
                        std::cout << "prewarm_progress=" << done << '/'
                                  << tasks.size() << '\n';
                    }
                } catch (...) {
                    stop.store(true, std::memory_order_relaxed);
                    std::lock_guard<std::mutex> lock(exception_mutex);
                    if (!first_exception) first_exception = std::current_exception();
                }
            });
        }
        for (std::thread& worker : workers) worker.join();
        if (first_exception) std::rethrow_exception(first_exception);

        const double seconds = std::chrono::duration<double>(
            std::chrono::steady_clock::now() - start).count();
        std::cout << "prewarm_seconds=" << seconds << '\n'
                  << "prewarm_complete=true\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 2;
    }
}
