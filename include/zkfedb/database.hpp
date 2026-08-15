#pragma once

#include <cstddef>
#include <string>
#include <unordered_map>
#include <vector>

namespace zkfedb {

// One database record. It contains a key and its value; within a database,
// each key is associated with exactly one value.
struct DatabaseEntry {
    std::string key;
    std::string value;
};

using Database = std::vector<DatabaseEntry>;
using DatabaseKeyIndex = std::unordered_map<std::string, std::size_t>;

// Required bit lengths of the key and value in every database record.
struct DatabaseRecordLengths {
    std::size_t key_bit_length = 0;
    std::size_t value_bit_length = 0;

    std::size_t record_bit_length() const;
};

bool is_bit_string(const std::string& value);
// Validates the external database boundary and returns the key index built by
// that pass so later protocol stages can reuse it.
DatabaseKeyIndex validate_database(
    const Database& database,
    const DatabaseRecordLengths& lengths);
Database read_database(const std::string& path,
                       const DatabaseRecordLengths& lengths);
void write_database(const std::string& path,
                    const Database& database,
                    const DatabaseRecordLengths& lengths);

Database set_union(const Database& left,
                   const Database& right,
                   const DatabaseRecordLengths& lengths);
Database set_intersection(const Database& left,
                          const Database& right,
                          const DatabaseRecordLengths& lengths);
Database set_difference(const Database& left,
                        const Database& right,
                        const DatabaseRecordLengths& lengths);
bool databases_equal(const Database& left,
                     const Database& right,
                     const DatabaseRecordLengths& lengths);

} // namespace zkfedb
