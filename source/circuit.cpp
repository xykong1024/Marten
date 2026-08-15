#include "zkfedb/circuit.hpp"

#include <fstream>
#include <stdexcept>
#include <utility>

namespace zkfedb {

namespace {

namespace set_circuit = basic_protocols::set_operations::so;

// Checks that the child index is valid for the previous layer.
void validate_child_index(int child, std::size_t previous_size,
                          const char* field) {
    if (child < 0 || static_cast<std::size_t>(child) >= previous_size) {
        throw std::invalid_argument(
            std::string("circuit: invalid ") + field + " child index.");
    }
}

// Appends a set-operation gate and returns its output wire index.
std::size_t append_gate(set_circuit::Circuit& circuit,
                        set_circuit::GateType type,
                        std::size_t first_input,
                        std::size_t second_input) {
    const std::size_t output = circuit.input_count + circuit.gates.size();
    circuit.gates.push_back(
        set_circuit::Gate{type, first_input, second_input});
    return output;
}

// Evaluates a Boolean circuit whose structure and input are already valid.
bool evaluate_validated_boolean_circuit(
    const BooleanCircuit& circuit,
    const std::string& input_bits) {
    std::vector<bool> previous;
    previous.reserve(input_bits.size());
    for (char bit : input_bits) {
        previous.push_back(bit == '1');
    }

    for (std::size_t layer_index = 1;
         layer_index < circuit.layers.size(); ++layer_index) {
        std::vector<bool> current;
        current.reserve(circuit.layers[layer_index].size());
        for (const BooleanGate& gate : circuit.layers[layer_index]) {
            const bool left = previous[static_cast<std::size_t>(
                gate.left_child)];
            switch (gate.type) {
                case BooleanGateType::and_gate:
                    current.push_back(left && previous[
                        static_cast<std::size_t>(gate.right_child)]);
                    break;
                case BooleanGateType::or_gate:
                    current.push_back(left || previous[
                        static_cast<std::size_t>(gate.right_child)]);
                    break;
                case BooleanGateType::not_gate:
                    current.push_back(!left);
                    break;
                case BooleanGateType::input:
                    throw std::invalid_argument(
                        "circuit: unexpected internal input gate.");
            }
        }
        previous = std::move(current);
    }
    return previous.front();
}

} // namespace

// Reads a layered Boolean circuit from a file. The selected transformation
// performs the single structural validation pass before protocol execution.
BooleanCircuit read_boolean_circuit(const std::string& path) {
    std::ifstream input(path);
    if (!input) {
        throw std::runtime_error(
            "read_boolean_circuit: unable to open " + path + ".");
    }

    std::size_t layer_count = 0;
    if (!(input >> layer_count) || layer_count == 0) {
        throw std::runtime_error(
            "read_boolean_circuit: invalid layer count.");
    }

    BooleanCircuit circuit;
    circuit.layers.resize(layer_count);
    for (std::size_t layer_index = 0; layer_index < layer_count;
         ++layer_index) {
        std::size_t gate_count = 0;
        if (!(input >> gate_count) || gate_count == 0) {
            throw std::runtime_error(
                "read_boolean_circuit: invalid gate count.");
        }
        auto& layer = circuit.layers[layer_index];
        layer.reserve(gate_count);
        for (std::size_t gate_index = 0; gate_index < gate_count;
             ++gate_index) {
            std::size_t id = 0;
            int type = 0;
            int left = -1;
            int right = -1;
            if (!(input >> id >> type >> left >> right)) {
                throw std::runtime_error(
                    "read_boolean_circuit: malformed gate record.");
            }
            if (type < static_cast<int>(BooleanGateType::and_gate) ||
                type > static_cast<int>(BooleanGateType::input)) {
                throw std::runtime_error(
                    "read_boolean_circuit: unsupported gate type.");
            }
            layer.push_back(BooleanGate{
                id, static_cast<BooleanGateType>(type), left, right});
        }
    }
    std::string trailing;
    if (input >> trailing) {
        throw std::runtime_error(
            "read_boolean_circuit: trailing data after the last gate.");
    }
    return circuit;
}

// Checks that the Boolean circuit has a valid layered structure.
void validate_boolean_circuit(const BooleanCircuit& circuit) {
    if (circuit.layers.empty() || circuit.layers.front().empty() ||
        circuit.layers.back().size() != 1U) {
        throw std::invalid_argument(
            "circuit: expected nonempty layers and one output gate.");
    }

    const auto& input_layer = circuit.layers.front();
    for (std::size_t index = 0; index < input_layer.size(); ++index) {
        if (input_layer[index].type != BooleanGateType::input ||
            input_layer[index].id != index) {
            throw std::invalid_argument(
                "circuit: the first layer must contain ordered input gates.");
        }
    }

    for (std::size_t layer_index = 1;
         layer_index < circuit.layers.size(); ++layer_index) {
        const std::size_t previous_size =
            circuit.layers[layer_index - 1U].size();
        const auto& layer = circuit.layers[layer_index];
        for (std::size_t index = 0; index < layer.size(); ++index) {
            const BooleanGate& gate = layer[index];
            if (gate.id != index || gate.type == BooleanGateType::input) {
                throw std::invalid_argument(
                    "circuit: internal gates must be ordered and non-input.");
            }
            if (gate.type != BooleanGateType::and_gate &&
                gate.type != BooleanGateType::or_gate &&
                gate.type != BooleanGateType::not_gate) {
                throw std::invalid_argument(
                    "circuit: unsupported internal gate type.");
            }
            validate_child_index(
                gate.left_child, previous_size, "left");
            // NOT uses only left_child; its right_child is a placeholder.
            if (gate.type != BooleanGateType::not_gate) {
                validate_child_index(
                    gate.right_child, previous_size, "right");
            }
        }
    }
}

// Returns whether the Boolean circuit contains no NOT gates.
bool is_monotone(const BooleanCircuit& circuit) {
    validate_boolean_circuit(circuit);
    for (std::size_t layer_index = 1;
         layer_index < circuit.layers.size(); ++layer_index) {
        for (const BooleanGate& gate : circuit.layers[layer_index]) {
            if (gate.type == BooleanGateType::not_gate) {
                return false;
            }
        }
    }
    return true;
}

// Evaluates the Boolean circuit on the given input bits.
bool evaluate_boolean_circuit(const BooleanCircuit& circuit,
                              const std::string& input_bits) {
    validate_boolean_circuit(circuit);
    if (input_bits.size() != circuit.layers.front().size()) {
        throw std::invalid_argument(
            "evaluate_boolean_circuit: input length does not match circuit.");
    }
    if (!is_bit_string(input_bits)) {
        throw std::invalid_argument(
            "evaluate_boolean_circuit: input must contain only 0 and 1.");
    }
    return evaluate_validated_boolean_circuit(circuit, input_bits);
}

// Returns the database records accepted by the Boolean circuit.
Database evaluate_database_query(const BooleanCircuit& circuit,
                                 const Database& database,
                                 const DatabaseRecordLengths& lengths) {
    validate_database(database, lengths);
    validate_boolean_circuit(circuit);
    if (lengths.record_bit_length() != circuit.layers.front().size()) {
        throw std::invalid_argument(
            "evaluate_database_query: record and circuit sizes differ.");
    }
    Database output;
    for (const DatabaseEntry& entry : database) {
        if (evaluate_validated_boolean_circuit(
                circuit, entry.key + entry.value)) {
            output.push_back(entry);
        }
    }
    return output;
}

namespace circuit_transform {

// Converts a Boolean circuit into the ZD23 set-operation circuit.
CircuitTransformation zd23(const BooleanCircuit& boolean_circuit) {
    validate_boolean_circuit(boolean_circuit);
    const std::size_t inputs = boolean_circuit.layers.front().size();
    set_circuit::Circuit result;
    result.input_count = 2U * inputs;

    // Public input order is S_1^0,S_1^1,...,S_l^0,S_l^1.
    std::vector<std::pair<std::size_t, std::size_t>> previous;
    previous.reserve(inputs);
    for (std::size_t index = 0; index < inputs; ++index) {
        previous.emplace_back(2U * index, 2U * index + 1U);
    }

    for (std::size_t layer_index = 1;
         layer_index < boolean_circuit.layers.size(); ++layer_index) {
        std::vector<std::pair<std::size_t, std::size_t>> current;
        current.reserve(boolean_circuit.layers[layer_index].size());
        for (const BooleanGate& gate : boolean_circuit.layers[layer_index]) {
            const auto& left = previous[static_cast<std::size_t>(
                gate.left_child)];
            if (gate.type == BooleanGateType::not_gate) {
                //  (S_c^0,S_c^1)=(S_a^1,S_a^0).
                current.emplace_back(left.second, left.first);
                continue;
            }
            const auto& right = previous[static_cast<std::size_t>(
                gate.right_child)];
            if (gate.type == BooleanGateType::and_gate) {
                const std::size_t zero = append_gate(
                    result, set_circuit::GateType::set_union,
                    left.first, right.first);
                const std::size_t one = append_gate(
                    result, set_circuit::GateType::intersection,
                    left.second, right.second);
                current.emplace_back(zero, one);
            } else if (gate.type == BooleanGateType::or_gate) {
                const std::size_t zero = append_gate(
                    result, set_circuit::GateType::intersection,
                    left.first, right.first);
                const std::size_t one = append_gate(
                    result, set_circuit::GateType::set_union,
                    left.second, right.second);
                current.emplace_back(zero, one);
            }
        }
        previous = std::move(current);
    }
    result.output_wire = previous.front().second;
    return CircuitTransformation{std::move(result)};
}

// Converts a monotone Boolean circuit into the Marten-M set-operation circuit.
CircuitTransformation marten_m(const BooleanCircuit& boolean_circuit) {
    if (!is_monotone(boolean_circuit)) {
        throw std::invalid_argument(
            "Trans-M: the Boolean circuit contains a NOT gate.");
    }

    set_circuit::Circuit result;
    result.input_count = boolean_circuit.layers.front().size();
    std::vector<std::size_t> previous(result.input_count);
    for (std::size_t index = 0; index < previous.size(); ++index) {
        previous[index] = index;
    }

    for (std::size_t layer_index = 1;
         layer_index < boolean_circuit.layers.size(); ++layer_index) {
        std::vector<std::size_t> current;
        current.reserve(boolean_circuit.layers[layer_index].size());
        for (const BooleanGate& gate : boolean_circuit.layers[layer_index]) {
            const set_circuit::GateType type =
                gate.type == BooleanGateType::and_gate
                    ? set_circuit::GateType::intersection
                    : set_circuit::GateType::set_union;
            current.push_back(append_gate(
                result, type,
                previous[static_cast<std::size_t>(gate.left_child)],
                previous[static_cast<std::size_t>(gate.right_child)]));
        }
        previous = std::move(current);
    }
    result.output_wire = previous.front();
    return CircuitTransformation{std::move(result)};
}

// Converts a Boolean circuit into the Marten-G set-operation circuit.
CircuitTransformation marten_g(const BooleanCircuit& boolean_circuit) {
    validate_boolean_circuit(boolean_circuit);
    const std::size_t inputs = boolean_circuit.layers.front().size();
    set_circuit::Circuit result;
    result.input_count = inputs + 1U;
    const std::size_t database_key_set = inputs;

    std::vector<std::size_t> previous(inputs);
    for (std::size_t index = 0; index < inputs; ++index) {
        previous[index] = index;
    }

    for (std::size_t layer_index = 1;
         layer_index < boolean_circuit.layers.size(); ++layer_index) {
        std::vector<std::size_t> current;
        current.reserve(boolean_circuit.layers[layer_index].size());
        for (const BooleanGate& gate : boolean_circuit.layers[layer_index]) {
            const std::size_t left = previous[
                static_cast<std::size_t>(gate.left_child)];
            if (gate.type == BooleanGateType::not_gate) {
                // Trans-G: S_b^1=S_D\S_a^1. The partition operation has
                // difference semantics and selects the cheaper proof
                current.push_back(append_gate(
                    result, set_circuit::GateType::partition,
                    database_key_set, left));
                continue;
            }
            const set_circuit::GateType type =
                gate.type == BooleanGateType::and_gate
                    ? set_circuit::GateType::intersection
                    : set_circuit::GateType::set_union;
            current.push_back(append_gate(
                result, type, left,
                previous[static_cast<std::size_t>(gate.right_child)]));
        }
        previous = std::move(current);
    }
    result.output_wire = previous.front();
    return CircuitTransformation{std::move(result)};
}

} // namespace circuit_transform

} // namespace zkfedb
