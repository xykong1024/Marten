#pragma once

#include <algorithm>
#include <atomic>
#include <exception>
#include <functional>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include "zkfedb/basic_protocols/zks.hpp"
#include "zkfedb/circuit.hpp"
#include "zkfedb/database.hpp"

namespace zkfedb::schemes::detail {

using basic_protocols::zks::Set;

struct InputBitSets {
    std::vector<Set> zero;
    std::vector<Set> one;
};

struct PreparedDatabase {
    Set keys;
    InputBitSets bits;
    const DatabaseKeyIndex* key_index = nullptr;
};

template <typename Function>
auto parallel_collect(std::size_t count, Function&& function) {
    using Result = std::invoke_result_t<Function, std::size_t>;
    std::vector<std::optional<Result>> slots(count);
    if (count == 0U) return std::vector<Result>{};
    if (count == 1U) {
        std::vector<Result> result;
        result.push_back(std::invoke(function, 0U));
        return result;
    }

    const unsigned int reported = std::thread::hardware_concurrency();
    const std::size_t worker_count = std::min(
        count, static_cast<std::size_t>(reported == 0U ? 1U : reported));
    std::atomic<std::size_t> next{0U};
    std::atomic<bool> stop{false};
    std::mutex failure_mutex;
    std::exception_ptr failure;
    const auto worker = [&]() {
        while (!stop.load(std::memory_order_relaxed)) {
            const std::size_t index =
                next.fetch_add(1U, std::memory_order_relaxed);
            if (index >= count) return;
            try {
                slots[index].emplace(std::invoke(function, index));
            } catch (...) {
                {
                    std::lock_guard<std::mutex> lock(failure_mutex);
                    if (!failure) failure = std::current_exception();
                }
                stop.store(true, std::memory_order_relaxed);
                return;
            }
        }
    };

    std::vector<std::thread> workers;
    workers.reserve(worker_count);
    for (std::size_t index = 0U; index < worker_count; ++index) {
        workers.emplace_back(worker);
    }
    for (std::thread& thread : workers) thread.join();
    if (failure) std::rethrow_exception(failure);

    std::vector<Result> result;
    result.reserve(count);
    for (std::optional<Result>& slot : slots) {
        result.push_back(std::move(*slot));
    }
    return result;
}

inline PreparedDatabase prepare_database(
    const Database& database,
    const DatabaseRecordLengths& lengths,
    const DatabaseKeyIndex& key_index
) {
    const std::size_t record_bits = lengths.record_bit_length();
    PreparedDatabase result{
        Set{},
        InputBitSets{
            std::vector<Set>(record_bits),
            std::vector<Set>(record_bits)},
        &key_index};
    result.keys.reserve(database.size());

    for (const DatabaseEntry& entry : database) {
        result.keys.push_back(entry.key);
        for (std::size_t index = 0; index < entry.key.size(); ++index) {
            (entry.key[index] == '0'
                 ? result.bits.zero[index]
                 : result.bits.one[index])
                .push_back(entry.key);
        }
        for (std::size_t index = 0; index < entry.value.size(); ++index) {
            const std::size_t bit_index = entry.key.size() + index;
            (entry.value[index] == '0'
                 ? result.bits.zero[bit_index]
                 : result.bits.one[bit_index])
                .push_back(entry.key);
        }
    }
    return result;
}

} // namespace zkfedb::schemes::detail
