#include <zkfedb/setup.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <stdexcept>
#include <vector>

#include <openssl/bn.h>

#include "rsa_group_internal.hpp"

#if defined(ZKFEDB_HAVE_AVX512_MB)
#include <crypto_mb/exp.h>
#include <crypto_mb/status.h>
#endif

namespace zkfedb {

struct RsaGroupBatchPowAccess {
    static const std::shared_ptr<const RsaGroupContext>& context(
        const RsaGroupElement& element
    ) {
        return element.context_;
    }

    static const BigInt& value(const RsaGroupElement& element) {
        return element.value_;
    }

    static RsaGroupElement from_reduced_value(
        const RsaGroupElement& prototype,
        BigInt value
    ) {
        return RsaGroupElement::from_reduced_value(
            prototype.context_, std::move(value));
    }
};

namespace {

std::atomic<std::uint64_t> avx512_batch_count{0U};
std::atomic<std::uint64_t> scalar_batch_count{0U};

#if defined(ZKFEDB_HAVE_AVX512_MB)
bool avx512_disabled_by_environment() {
    const char* value = std::getenv("ZKFEDB_DISABLE_AVX512_MB");
    return value != nullptr && value[0] == '1';
}
#endif

void append_scalar_results(
    std::vector<RsaGroupElement>& output,
    std::span<const RsaGroupPowTask> tasks
) {
    ++scalar_batch_count;
    for (const RsaGroupPowTask& task : tasks) {
        output.push_back(task.base->pow(*task.exponent));
    }
}

#if defined(ZKFEDB_HAVE_AVX512_MB)
bool append_avx512_results(
    std::vector<RsaGroupElement>& output,
    std::span<const RsaGroupPowTask> tasks
) {
    constexpr std::size_t lane_count = 8U;
    constexpr int modulus_bits = 2048;
    constexpr std::size_t modulus_words = 32U;

    const int exponent_bits = std::max(
        1, BN_num_bits(tasks.front().exponent->native_handle()));
    int common_exponent_bits = exponent_bits;
    for (const RsaGroupPowTask& task : tasks) {
        common_exponent_bits = std::max(
            common_exponent_bits,
            BN_num_bits(task.exponent->native_handle()));
    }
    const std::size_t exponent_words =
        (static_cast<std::size_t>(common_exponent_bits) + 63U) / 64U;

    std::array<std::array<int64u, modulus_words>, lane_count> bases{};
    std::array<std::vector<int64u>, lane_count> exponents;
    std::array<std::array<int64u, modulus_words>, lane_count> results{};
    std::array<int64u*, lane_count> result_ptrs{};
    std::array<const int64u*, lane_count> base_ptrs{};
    std::array<const int64u*, lane_count> exponent_ptrs{};
    std::array<const int64u*, lane_count> modulus_ptrs{};
    const RsaGroupPowTask& filler = tasks.front();
    const auto& modulus =
        RsaGroupBatchPowAccess::context(*filler.base)->modulus_le;
    const int modulus_bytes = static_cast<int>(
        modulus.size() * sizeof(std::uint64_t));

    for (std::size_t lane = 0; lane < lane_count; ++lane) {
        const RsaGroupPowTask& task =
            lane < tasks.size() ? tasks[lane] : filler;
        exponents[lane].assign(exponent_words, 0U);
        if (BN_bn2lebinpad(
                RsaGroupBatchPowAccess::value(*task.base).native_handle(),
                reinterpret_cast<unsigned char*>(bases[lane].data()),
                modulus_bytes) != modulus_bytes) {
            return false;
        }
        const int exponent_bytes = static_cast<int>(
            exponents[lane].size() * sizeof(std::uint64_t));
        if (BN_bn2lebinpad(
                task.exponent->native_handle(),
                reinterpret_cast<unsigned char*>(exponents[lane].data()),
                exponent_bytes) != exponent_bytes) {
            return false;
        }
        result_ptrs[lane] = results[lane].data();
        base_ptrs[lane] = bases[lane].data();
        exponent_ptrs[lane] = exponents[lane].data();
        static_assert(sizeof(int64u) == sizeof(std::uint64_t));
        modulus_ptrs[lane] =
            reinterpret_cast<const int64u*>(modulus.data());
    }

    const int base_buffer_size = mbx_exp_BufferSize(modulus_bits);
    if (base_buffer_size <= 0) {
        return false;
    }
    const std::size_t extra_words =
        exponent_words > modulus_words ? exponent_words - modulus_words : 0U;
    const std::size_t buffer_size =
        static_cast<std::size_t>(base_buffer_size) +
        extra_words * lane_count * sizeof(std::uint64_t);
    std::vector<std::uint8_t> scratch(buffer_size);
    const mbx_status status = mbx_exp2048_mb8(
        result_ptrs.data(), base_ptrs.data(), exponent_ptrs.data(),
        common_exponent_bits, modulus_ptrs.data(), modulus_bits,
        scratch.data(), static_cast<int>(scratch.size()));
    for (std::size_t lane = 0; lane < tasks.size(); ++lane) {
        if (MBX_GET_STS(status, static_cast<int>(lane)) != MBX_STATUS_OK) {
            return false;
        }
    }

    for (std::size_t lane = 0; lane < tasks.size(); ++lane) {
        BigInt value;
        if (BN_lebin2bn(
                reinterpret_cast<const unsigned char*>(results[lane].data()),
                modulus_bytes, value.native_handle()) == nullptr) {
            return false;
        }
        output.push_back(RsaGroupBatchPowAccess::from_reduced_value(
            *tasks[lane].base, std::move(value)));
    }
    ++avx512_batch_count;
    return true;
}
#endif

} // namespace

std::vector<RsaGroupElement> pow_batch(
    std::span<const RsaGroupPowTask> tasks
) {
    std::vector<RsaGroupElement> output;
    output.reserve(tasks.size());
    if (tasks.empty()) {
        return output;
    }

    const RsaGroupElement* first_base = tasks.front().base;
    if (first_base == nullptr || tasks.front().exponent == nullptr ||
        !RsaGroupBatchPowAccess::context(*first_base)) {
        throw std::invalid_argument("pow_batch: invalid task.");
    }
    for (const RsaGroupPowTask& task : tasks) {
        if (task.base == nullptr || task.exponent == nullptr ||
            RsaGroupBatchPowAccess::context(*task.base) !=
                RsaGroupBatchPowAccess::context(*first_base) ||
            !task.exponent->is_non_negative()) {
            throw std::invalid_argument(
                "pow_batch: tasks require one group and nonnegative exponents.");
        }
    }

    constexpr std::size_t lane_count = 8U;
    for (std::size_t offset = 0; offset < tasks.size(); offset += lane_count) {
        const std::size_t count =
            std::min(lane_count, tasks.size() - offset);
        const std::span<const RsaGroupPowTask> chunk = tasks.subspan(offset, count);
        bool completed = false;
#if defined(ZKFEDB_HAVE_AVX512_MB)
        if (chunk.size() >= 4U &&
            !avx512_disabled_by_environment() &&
            RsaGroupBatchPowAccess::context(*first_base)->modulus_bits ==
                2048U) {
            completed = append_avx512_results(output, chunk);
        }
#endif
        if (!completed) {
            append_scalar_results(output, chunk);
        }
    }
    return output;
}

BatchPowStatistics batch_pow_statistics() {
    return BatchPowStatistics{
        avx512_batch_count.load(), scalar_batch_count.load()};
}

void reset_batch_pow_statistics() {
    avx512_batch_count.store(0U);
    scalar_batch_count.store(0U);
}

} // namespace zkfedb
