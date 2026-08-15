#pragma once

#include <cstddef>
#include <string>
#include <vector>

#include "zkfedb/basic_protocols/set_operations.hpp"
#include "zkfedb/database.hpp"

namespace zkfedb {

enum class BooleanGateType : int {
    and_gate = 1,
    or_gate = 2,
    not_gate = 3,
    input = 4,
};

struct BooleanGate {
    std::size_t id = 0;
    BooleanGateType type = BooleanGateType::input;
    int left_child = -1;
    int right_child = -1;
};

struct BooleanCircuit {
    std::vector<std::vector<BooleanGate>> layers;
};

struct CircuitTransformation {
    basic_protocols::set_operations::so::Circuit set_circuit;
};

BooleanCircuit read_boolean_circuit(const std::string& path);
void validate_boolean_circuit(const BooleanCircuit& circuit);
bool is_monotone(const BooleanCircuit& circuit);
bool evaluate_boolean_circuit(const BooleanCircuit& circuit,
                              const std::string& input_bits);
Database evaluate_database_query(const BooleanCircuit& circuit,
                                 const Database& database,
                                 const DatabaseRecordLengths& lengths);

namespace circuit_transform {

CircuitTransformation zd23(const BooleanCircuit& circuit);

CircuitTransformation marten_m(const BooleanCircuit& circuit);

CircuitTransformation marten_g(const BooleanCircuit& circuit);

}

}
