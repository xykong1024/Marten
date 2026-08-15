#pragma once

#include <charconv>
#include <chrono>
#include <cstddef>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <system_error>

#include "zkfedb/circuit.hpp"
#include "zkfedb/database.hpp"
#include "zkfedb/setup.hpp"

namespace zkfedb::apps {

struct Inputs {
    DatabaseRecordLengths lengths;
    Database database;
    BooleanCircuit circuit;
    Database expected_output;
    std::string database_path;
    std::string circuit_path;
    std::string expected_output_path;
};

inline std::string normalized_path(const char* path) {
    return std::filesystem::absolute(path).lexically_normal().string();
}

inline DatabaseRecordLengths infer_record_lengths(const char* path) {
    std::ifstream input(path);
    if (!input) {
        throw std::runtime_error(
            std::string("unable to open database for length inference: ") +
            path);
    }
    std::string line;
    while (std::getline(input, line)) {
        std::istringstream record(line);
        std::string key;
        std::string value;
        std::string extra;
        if (!(record >> key >> value) || (record >> extra)) {
            throw std::runtime_error(
                std::string("malformed first database record in ") + path);
        }
        if (!zkfedb::is_bit_string(key) ||
            !zkfedb::is_bit_string(value)) {
            throw std::runtime_error(
                std::string("non-binary first database record in ") + path);
        }
        return DatabaseRecordLengths{key.size(), value.size()};
    }
    throw std::runtime_error(
        std::string("cannot infer lengths from an empty database: ") + path);
}

inline std::size_t parse_bit_length(const char* text,
                                    const char* field_name) {
    std::size_t value = 0;
    const char* end = text + std::char_traits<char>::length(text);
    const auto [position, error] = std::from_chars(text, end, value);
    if (error != std::errc{} || position != end || value == 0) {
        throw std::invalid_argument(
            std::string(field_name) + " must be a positive integer.");
    }
    return value;
}

inline Inputs read_inputs(int argc, char** argv) {
    const char* database_path = nullptr;
    const char* circuit_path = nullptr;
    const char* output_path = nullptr;
    DatabaseRecordLengths lengths;
    if (argc == 4) {
        database_path = argv[1];
        circuit_path = argv[2];
        output_path = argv[3];
        lengths = infer_record_lengths(database_path);
    } else if (argc == 6) {
        lengths = DatabaseRecordLengths{
            parse_bit_length(argv[1], "key-bits"),
            parse_bit_length(argv[2], "value-bits")};
        database_path = argv[3];
        circuit_path = argv[4];
        output_path = argv[5];
    } else {
        throw std::invalid_argument(
            "usage: <program> <database> <circuit> <expected-output>\n"
            "   or: <program> <key-bits> <value-bits> "
            "<database> <circuit> <expected-output>");
    }
    static_cast<void>(lengths.record_bit_length());
    return Inputs{
        lengths,
        read_database(database_path, lengths),
        read_boolean_circuit(circuit_path),
        read_database(output_path, lengths),
        normalized_path(database_path),
        normalized_path(circuit_path),
        normalized_path(output_path)};
}

inline void print_inputs(const Inputs& inputs) {
    std::cout << "key_bits=" << inputs.lengths.key_bit_length << '\n'
              << "value_bits=" << inputs.lengths.value_bit_length << '\n'
              << "database_records=" << inputs.database.size() << '\n'
              << "database_path=" << inputs.database_path << '\n'
              << "circuit_path=" << inputs.circuit_path << '\n'
              << "expected_output_path=" << inputs.expected_output_path
              << '\n';
}

template <typename Action>
double elapsed_milliseconds(Action&& action) {
    const auto start = std::chrono::steady_clock::now();
    action();
    const auto stop = std::chrono::steady_clock::now();
    return std::chrono::duration<double, std::milli>(stop - start).count();
}

inline void print_time(const char* phase, double milliseconds) {
    std::cout << phase << "_ms=" << milliseconds << '\n';
}

} // namespace zkfedb::apps
