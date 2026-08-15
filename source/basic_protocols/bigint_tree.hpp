#pragma once

#include <cstddef>
#include <stdexcept>
#include <utility>
#include <vector>

#include "zkfedb/setup.hpp"

namespace zkfedb::basic_protocols::bigint_tree {

// Multiplying similarly sized subproducts avoids repeatedly multiplying a
// small prime into an ever-growing accumulator.
inline BigInt balanced_product_range(
    const std::vector<const BigInt*>& factors,
    std::size_t begin,
    std::size_t end
) {
    const std::size_t count = end - begin;
    if (count == 0U) {
        return BigInt(1U);
    }
    if (count == 1U) {
        return *factors[begin];
    }

    const std::size_t middle = begin + count / 2U;
    BigInt left = balanced_product_range(factors, begin, middle);
    BigInt right = balanced_product_range(factors, middle, end);
    return left * right;
}

inline BigInt balanced_product(
    const std::vector<const BigInt*>& factors
) {
    return balanced_product_range(factors, 0U, factors.size());
}

class ProductTree {
public:
    explicit ProductTree(std::vector<const BigInt*> factors)
        : leaves_(std::move(factors)) {
        for (const BigInt* factor : leaves_) {
            if (factor == nullptr) {
                throw std::invalid_argument(
                    "Product tree contains a null factor.");
            }
        }
        build();
    }

    // Transfer the root after reconstruct() when the caller also needs the
    // product. Leaves remain borrowed; only an owned internal root is moved.
    BigInt take_product() {
        if (leaves_.empty()) {
            return BigInt(1U);
        }
        if (levels_.empty()) {
            return *leaves_.front();
        }
        return std::move(levels_.back().front());
    }

    // Reconstruct the unique CRT value in [0, product). A top-down remainder
    // tree first computes (product / p_i) mod p_i without dividing the full
    // product by every leaf. All inversions therefore stay prime-sized. A
    // bottom-up tree then forms the weighted CRT sum with balanced products.
    BigInt reconstruct(const std::vector<BigInt>& leaf_remainders) const {
        if (leaves_.empty()) {
            if (!leaf_remainders.empty()) {
                throw std::invalid_argument(
                    "CRT remainder count does not match the product tree.");
            }
            return BigInt{};
        }
        if (leaf_remainders.size() != leaves_.size()) {
            throw std::invalid_argument(
                "CRT remainder count does not match the product tree.");
        }

        std::vector<BigInt> cofactor_remainders{BigInt(1U)};
        for (std::size_t level = level_count() - 1U;
             level > 0U; --level) {
            const std::size_t child_count = level_size(level - 1U);
            std::vector<BigInt> next;
            next.reserve(child_count);
            for (std::size_t parent = 0U;
                 parent < cofactor_remainders.size(); ++parent) {
                const std::size_t left = parent * 2U;
                const std::size_t right = left + 1U;
                if (right < child_count) {
                    next.push_back(
                        cofactor_remainders[parent].mod_mul(
                            modulus(level - 1U, right),
                            modulus(level - 1U, left)));
                    next.push_back(
                        cofactor_remainders[parent].mod_mul(
                            modulus(level - 1U, left),
                            modulus(level - 1U, right)));
                } else {
                    next.push_back(
                        cofactor_remainders[parent] %
                        modulus(level - 1U, left));
                }
            }
            cofactor_remainders = std::move(next);
        }

        std::vector<BigInt> weighted_remainders;
        weighted_remainders.reserve(leaf_remainders.size());
        for (std::size_t index = 0U;
             index < leaf_remainders.size(); ++index) {
            const BigInt& prime = *leaves_[index];
            const BigInt inverse =
                cofactor_remainders[index].mod_inverse(prime);
            weighted_remainders.push_back(
                (leaf_remainders[index] % prime).mod_mul(
                    inverse, prime));
        }

        for (std::size_t level = 0U;
             level + 1U < level_count(); ++level) {
            const std::size_t parent_count = level_size(level + 1U);
            std::vector<BigInt> next;
            next.reserve(parent_count);
            for (std::size_t parent = 0U;
                 parent < parent_count; ++parent) {
                const std::size_t left = parent * 2U;
                const std::size_t right = left + 1U;
                if (right < weighted_remainders.size()) {
                    next.push_back(
                        (weighted_remainders[left] *
                             modulus(level, right) +
                         weighted_remainders[right] *
                             modulus(level, left)) %
                        modulus(level + 1U, parent));
                } else {
                    next.push_back(weighted_remainders[left]);
                }
            }
            weighted_remainders = std::move(next);
        }
        return std::move(weighted_remainders.front());
    }

private:
    void build() {
        if (leaves_.size() <= 1U) {
            return;
        }

        std::vector<BigInt> first;
        first.reserve((leaves_.size() + 1U) / 2U);
        for (std::size_t index = 0U;
             index + 1U < leaves_.size(); index += 2U) {
            first.push_back(*leaves_[index] * *leaves_[index + 1U]);
        }
        if ((leaves_.size() & 1U) != 0U) {
            first.push_back(*leaves_.back());
        }
        levels_.push_back(std::move(first));

        while (levels_.back().size() > 1U) {
            const std::vector<BigInt>& current = levels_.back();
            std::vector<BigInt> next;
            next.reserve((current.size() + 1U) / 2U);
            for (std::size_t index = 0U;
                 index + 1U < current.size(); index += 2U) {
                next.push_back(current[index] * current[index + 1U]);
            }
            if ((current.size() & 1U) != 0U) {
                next.push_back(current.back());
            }
            levels_.push_back(std::move(next));
        }
    }

    std::size_t level_count() const {
        return leaves_.empty() ? 0U : levels_.size() + 1U;
    }

    std::size_t level_size(std::size_t level) const {
        return level == 0U ? leaves_.size() : levels_[level - 1U].size();
    }

    const BigInt& modulus(std::size_t level, std::size_t index) const {
        return level == 0U ? *leaves_[index]
                           : levels_[level - 1U][index];
    }

    std::vector<const BigInt*> leaves_;
    std::vector<std::vector<BigInt>> levels_;
};

} // namespace zkfedb::basic_protocols::bigint_tree
