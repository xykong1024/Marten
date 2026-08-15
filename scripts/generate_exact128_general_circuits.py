#!/usr/bin/env python3
"""Generate deterministic, non-degenerate 128-gate general circuits.

The generator fixes the input count, layer widths, total number of internal
gates, and gate-type counts before any protocol benchmark is run.  It selects
the first deterministic seed whose output contains between 25% and 75% of the
database records.  Selection never depends on ZD or Marten timings.
"""

from __future__ import annotations

import argparse
import random
from dataclasses import dataclass
from pathlib import Path


AND = 1
OR = 2
NOT = 3
INPUT = 4

INPUT_COUNT = 14
INTERNAL_WIDTHS = [7] * 17 + [4, 2, 2, 1]
INTERNAL_GATE_COUNT = sum(INTERNAL_WIDTHS)
MANDATORY_BINARY_LAYERS = {0, 17, 18, 20}

TARGETS = {
    "1_1": {AND: 32, OR: 32, NOT: 64},
    "1_2": {AND: 42, OR: 43, NOT: 43},
    "1_4": {AND: 51, OR: 51, NOT: 26},
}


@dataclass(frozen=True)
class Gate:
    kind: int
    left: int
    right: int = 0


def read_database(path: Path) -> list[tuple[str, str]]:
    records: list[tuple[str, str]] = []
    for line_number, raw in enumerate(path.read_text().splitlines(), 1):
        fields = raw.split()
        if len(fields) != 2:
            raise ValueError(f"{path}:{line_number}: malformed database row")
        key, value = fields
        if len(key) + len(value) != INPUT_COUNT:
            raise ValueError(
                f"{path}:{line_number}: expected {INPUT_COUNT} record bits"
            )
        records.append((key, value))
    if not records:
        raise ValueError(f"{path}: empty database")
    return records


def mandatory_positions() -> list[tuple[int, int]]:
    return [
        (layer_index, gate_index)
        for layer_index, width in enumerate(INTERNAL_WIDTHS)
        if layer_index in MANDATORY_BINARY_LAYERS
        for gate_index in range(width)
    ]


def assign_gate_types(
    counts: dict[int, int], rng: random.Random
) -> list[list[int]]:
    kinds = [[0] * width for width in INTERNAL_WIDTHS]
    remaining = counts.copy()

    # The first and narrowing layers must have enough binary child slots to
    # cover every gate in the preceding layer.  Split these mandatory gates
    # evenly between AND and OR.
    for ordinal, (layer_index, gate_index) in enumerate(mandatory_positions()):
        preferred = AND if ordinal % 2 == 0 else OR
        alternate = OR if preferred == AND else AND
        kind = preferred if remaining[preferred] else alternate
        if remaining[kind] == 0:
            raise ValueError("insufficient binary gates for the layer skeleton")
        kinds[layer_index][gate_index] = kind
        remaining[kind] -= 1

    pool = [kind for kind, count in remaining.items() for _ in range(count)]
    rng.shuffle(pool)
    pool_index = 0
    for layer_index, layer in enumerate(kinds):
        for gate_index, kind in enumerate(layer):
            if kind:
                continue
            layer[gate_index] = pool[pool_index]
            pool_index += 1
    if pool_index != len(pool):
        raise AssertionError("gate-type pool was not consumed")
    return kinds


def wire_layer(
    kinds: list[int], previous_width: int, rng: random.Random
) -> list[Gate]:
    slots: list[tuple[int, int]] = []
    for gate_index, kind in enumerate(kinds):
        slots.append((gate_index, 0))
        if kind != NOT:
            slots.append((gate_index, 1))
    if len(slots) < previous_width:
        raise ValueError("layer cannot cover all preceding gates")

    rng.shuffle(slots)
    children: list[list[int | None]] = [[None, None] for _ in kinds]
    previous_indices = list(range(previous_width))
    rng.shuffle(previous_indices)
    for slot, child in zip(slots, previous_indices):
        gate_index, side = slot
        children[gate_index][side] = child
    for gate_index, side in slots[previous_width:]:
        children[gate_index][side] = rng.randrange(previous_width)

    gates: list[Gate] = []
    for gate_index, kind in enumerate(kinds):
        left = children[gate_index][0]
        if left is None:
            raise AssertionError("missing left child")
        if kind == NOT:
            gates.append(Gate(kind, left, 0))
            continue
        right = children[gate_index][1]
        if right is None:
            raise AssertionError("missing right child")
        if right == left:
            right = (right + 1 + rng.randrange(previous_width - 1)) % previous_width
        gates.append(Gate(kind, left, right))
    return gates


def generate_circuit(counts: dict[int, int], seed: int) -> list[list[Gate]]:
    if sum(counts.values()) != INTERNAL_GATE_COUNT:
        raise ValueError("target counts do not sum to 128")
    rng = random.Random(seed)
    kinds = assign_gate_types(counts, rng)
    circuit: list[list[Gate]] = []
    previous_width = INPUT_COUNT
    for layer_kinds in kinds:
        layer = wire_layer(layer_kinds, previous_width, rng)
        circuit.append(layer)
        previous_width = len(layer)
    return circuit


def evaluate(circuit: list[list[Gate]], bits: str) -> bool:
    values = [character == "1" for character in bits]
    for layer in circuit:
        current: list[bool] = []
        for gate in layer:
            if gate.kind == AND:
                current.append(values[gate.left] and values[gate.right])
            elif gate.kind == OR:
                current.append(values[gate.left] or values[gate.right])
            elif gate.kind == NOT:
                current.append(not values[gate.left])
            else:
                raise AssertionError("unsupported gate kind")
        values = current
    if len(values) != 1:
        raise AssertionError("circuit does not have one output")
    return values[0]


def output_records(
    circuit: list[list[Gate]], records: list[tuple[str, str]]
) -> list[tuple[str, str]]:
    return [
        (key, value)
        for key, value in records
        if evaluate(circuit, key + value)
    ]


def assert_all_gates_reach_output(circuit: list[list[Gate]]) -> None:
    needed = {0}
    for layer in reversed(circuit):
        if needed != set(range(len(layer))):
            raise AssertionError("the circuit contains a gate not reaching the output")
        previous_needed: set[int] = set()
        for gate_index in needed:
            gate = layer[gate_index]
            previous_needed.add(gate.left)
            if gate.kind != NOT:
                previous_needed.add(gate.right)
        needed = previous_needed
    if needed != set(range(INPUT_COUNT)):
        raise AssertionError("not every input wire reaches the output")


def write_circuit(path: Path, circuit: list[list[Gate]]) -> None:
    lines = [str(1 + len(circuit))]
    input_fields = [str(INPUT_COUNT)]
    for gate_id in range(INPUT_COUNT):
        input_fields.extend((str(gate_id), str(INPUT), "0", "0"))
    lines.append(" ".join(input_fields))
    for layer in circuit:
        fields = [str(len(layer))]
        for gate_id, gate in enumerate(layer):
            fields.extend(
                (str(gate_id), str(gate.kind), str(gate.left), str(gate.right))
            )
        lines.append(" ".join(fields))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", newline="\n")


def write_database(path: Path, records: list[tuple[str, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(f"{key} {value}\n" for key, value in records), newline="\n"
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--output-root", type=Path, required=True)
    parser.add_argument("--base-seed", type=int, default=2026081100)
    arguments = parser.parse_args()

    records = read_database(arguments.database)
    minimum_output = len(records) // 4
    maximum_output = 3 * len(records) // 4
    manifest_lines = [
        "exact_internal_gates=128",
        f"input_wires={INPUT_COUNT}",
        "internal_widths=" + ",".join(map(str, INTERNAL_WIDTHS)),
        f"accepted_output_records={minimum_output}..{maximum_output}",
    ]

    for ratio_index, (ratio_name, counts) in enumerate(TARGETS.items(), 1):
        selected = None
        for offset in range(100_000):
            seed = arguments.base_seed + ratio_index * 100_000 + offset
            circuit = generate_circuit(counts, seed)
            assert_all_gates_reach_output(circuit)
            selected_output = output_records(circuit, records)
            if minimum_output <= len(selected_output) <= maximum_output:
                selected = (seed, circuit, selected_output)
                break
        if selected is None:
            raise RuntimeError(f"unable to find a balanced {ratio_name} circuit")

        seed, circuit, selected_output = selected
        circuit_path = (
            arguments.output_root
            / "circuits"
            / f"circuit7-{ratio_name}.txt"
        )
        output_path = (
            arguments.output_root / "Df" / f"Df7-{ratio_name}.txt"
        )
        write_circuit(circuit_path, circuit)
        write_database(output_path, selected_output)

        binary_count = counts[AND] + counts[OR]
        manifest_lines.extend(
            (
                f"[{ratio_name.replace('_', ':')}]",
                f"seed={seed}",
                f"and={counts[AND]}",
                f"or={counts[OR]}",
                f"not={counts[NOT]}",
                f"actual_ratio=1:{binary_count / counts[NOT]:.6f}",
                f"output_records={len(selected_output)}",
                f"circuit={circuit_path.name}",
                f"expected_output={output_path.name}",
            )
        )

    manifest_path = arguments.output_root / "MANIFEST-D7.txt"
    manifest_path.write_text("\n".join(manifest_lines) + "\n", newline="\n")
    print(manifest_path.read_text(), end="")


if __name__ == "__main__":
    main()
