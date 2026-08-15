#include "zkfedb/database.hpp"

#include <algorithm>
#include <fstream>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace zkfedb {

namespace {

// Builds a temporary key-to-value hash table for fast lookup. Callers validate
// key uniqueness before constructing it.
std::unordered_map<std::string, std::string> key_value_map(
    const Database& database
) {
    std::unordered_map<std::string, std::string> result;
    result.reserve(database.size());
    for (const DatabaseEntry& entry : database) {
        result.emplace(entry.key, entry.value);
    }
    return result;
}

} // namespace

// Checks that key_bit_length and value_bit_length are valid, then returns
// their sum as the bit length of one encoded record (key || value).
std::size_t DatabaseRecordLengths::record_bit_length() const {
    if (key_bit_length == 0 || value_bit_length == 0 ||
        key_bit_length >
            std::numeric_limits<std::size_t>::max() - value_bit_length) {
        throw std::invalid_argument(
            "database: invalid key or value bit length.");
    }
    return key_bit_length + value_bit_length;
}

// Returns true only when value is a nonempty string containing only 0 and 1.
bool is_bit_string(const std::string& value) {
    return !value.empty() &&
           std::all_of(value.begin(), value.end(), [](char bit) {
               return bit == '0' || bit == '1';
           });
}

// Checks that every key and value is binary, matches key_bit_length and
// value_bit_length, and that every key is unique.
DatabaseKeyIndex validate_database(
    const Database& database,
    const DatabaseRecordLengths& lengths) {
    static_cast<void>(lengths.record_bit_length());
    DatabaseKeyIndex seen;
    seen.reserve(database.size());

    for (std::size_t index = 0U; index < database.size(); ++index) {
        const DatabaseEntry& entry = database[index];
        if (!is_bit_string(entry.key) || !is_bit_string(entry.value)) {
            throw std::invalid_argument(
                "database: keys and values must be nonempty bit strings.");
        }
        if (entry.key.size() != lengths.key_bit_length ||
            entry.value.size() != lengths.value_bit_length) {
            throw std::invalid_argument(
                "database: record lengths do not match the user input.");
        }
        if (!seen.emplace(entry.key, index).second) {
            throw std::invalid_argument(
                "database: every key must occur exactly once.");
        }
    }
    return seen;
}

// Reads key-value records from a text file. Structural validation is performed
// once at the protocol boundary, where its reusable key index is retained.
Database read_database(const std::string& path,
                       const DatabaseRecordLengths& lengths) {
    std::ifstream input(path);
    if (!input) {
        throw std::runtime_error(
            "read_database: unable to open " + path + ".");
    }

    Database database;
    std::string line;
    std::size_t line_number = 0U;
    while (std::getline(input, line)) {
        ++line_number;
        std::istringstream record(line);
        DatabaseEntry entry;
        std::string extra_field;
        if (!(record >> entry.key >> entry.value) ||
            (record >> extra_field)) {
            throw std::runtime_error(
                "read_database: malformed key-value record at line " +
                std::to_string(line_number) + " in " + path + ".");
        }
        database.push_back(std::move(entry));
    }
    if (input.bad()) {
        throw std::runtime_error(
            "read_database: failed while reading " + path + ".");
    }
    static_cast<void>(lengths.record_bit_length());
    return database;
}

// Validates the database and writes each key-value record to a text file.
void write_database(const std::string& path,
                    const Database& database,
                    const DatabaseRecordLengths& lengths) {
    validate_database(database, lengths);
    std::ofstream output(path);
    if (!output) {
        throw std::runtime_error(
            "write_database: unable to open " + path + ".");
    }
    for (const DatabaseEntry& entry : database) {
        output << entry.key << ' ' << entry.value << '\n';
    }
    if (!output) {
        throw std::runtime_error(
            "write_database: failed while writing " + path + ".");
    }
}

// Returns all records from both databases, rejecting conflicting values for
// the same key.
Database set_union(const Database& left,
                   const Database& right,
                   const DatabaseRecordLengths& lengths) {
    validate_database(left, lengths);
    validate_database(right, lengths);
    Database result = left;
    auto values = key_value_map(left);
    for (const DatabaseEntry& entry : right) {
        const auto iterator = values.find(entry.key);
        if (iterator == values.end()) {
            result.push_back(entry);
        } else if (iterator->second != entry.value) {
            throw std::invalid_argument(
                "set_union: equal keys have different values.");
        }
    }
    return result;
}

// Returns records whose identical key-value pairs occur in both databases.
Database set_intersection(const Database& left,
                          const Database& right,
                          const DatabaseRecordLengths& lengths) {
    validate_database(left, lengths);
    validate_database(right, lengths);
    const auto right_values = key_value_map(right);
    Database result;
    for (const DatabaseEntry& entry : left) {
        const auto iterator = right_values.find(entry.key);
        if (iterator != right_values.end()) {
            if (iterator->second != entry.value) {
                throw std::invalid_argument(
                    "set_intersection: equal keys have different values.");
            }
            result.push_back(entry);
        }
    }
    return result;
}

// Returns records from left whose keys do not occur in right.
Database set_difference(const Database& left,
                        const Database& right,
                        const DatabaseRecordLengths& lengths) {
    validate_database(left, lengths);
    validate_database(right, lengths);
    const auto right_values = key_value_map(right);
    Database result;
    for (const DatabaseEntry& entry : left) {
        const auto iterator = right_values.find(entry.key);
        if (iterator == right_values.end()) {
            result.push_back(entry);
        } else if (iterator->second != entry.value) {
            throw std::invalid_argument(
                "set_difference: equal keys have different values.");
        }
    }
    return result;
}

// Returns whether two valid databases contain the same key-value pairs,
// regardless of record order.
bool databases_equal(const Database& left,
                     const Database& right,
                     const DatabaseRecordLengths& lengths) {
    try {
        validate_database(left, lengths);
        validate_database(right, lengths);
        if (left.size() != right.size()) {
            return false;
        }
        const auto left_values = key_value_map(left);
        const auto right_values = key_value_map(right);
        return left_values == right_values;
    } catch (const std::invalid_argument&) {
        return false;
    }
}

}
