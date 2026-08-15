#!/usr/bin/env python3
"""Regenerate nonzero-key databases and every expected query output."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path


AND = 1
OR = 2
NOT = 3
INPUT = 4


@dataclass(frozen=True)
class Gate:
    kind: int
    left: int
    right: int


def read_circuit(path: Path) -> list[list[Gate]]:
    tokens = iter(path.read_text().split())
    layer_count = int(next(tokens))
    layers: list[list[Gate]] = []
    for _ in range(layer_count):
        gate_count = int(next(tokens))
        layer: list[Gate] = []
        for _ in range(gate_count):
            next(tokens)  # gate identifier
            layer.append(
                Gate(int(next(tokens)), int(next(tokens)), int(next(tokens)))
            )
        layers.append(layer)
    try:
        next(tokens)
    except StopIteration:
        return layers
    raise ValueError(f"{path}: trailing circuit data")


def evaluate(layers: list[list[Gate]], bits: str) -> bool:
    if len(layers[0]) != len(bits):
        raise ValueError("record length does not match circuit input count")
    previous = [bit == "1" for bit in bits]
    for layer in layers[1:]:
        current: list[bool] = []
        for gate in layer:
            left = previous[gate.left]
            if gate.kind == AND:
                current.append(left and previous[gate.right])
            elif gate.kind == OR:
                current.append(left or previous[gate.right])
            elif gate.kind == NOT:
                current.append(not left)
            else:
                raise ValueError(f"unsupported internal gate type {gate.kind}")
        previous = current
    if len(previous) != 1:
        raise ValueError("circuit must have one output")
    return previous[0]


def write_records(path: Path, records: list[tuple[str, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(f"{key} {value}\n" for key, value in records),
        encoding="ascii",
        newline="\n",
    )


def database(bits: int) -> list[tuple[str, str]]:
    return [
        (format(value, f"0{bits}b"), format(value, f"0{bits}b"))
        for value in range(1, 1 << bits)
    ]


def circuit_jobs(root: Path) -> list[tuple[int, Path, Path]]:
    jobs: list[tuple[int, Path, Path]] = []
    table = root / "monotone" / "table"
    for path in sorted((table / "circuits").glob("circuit*.txt")):
        bits = int(path.stem.removeprefix("circuit"))
        jobs.append((bits, path, table / "Df" / f"Df{bits}.txt"))

    figure = root / "monotone" / "fig"
    for path in sorted((figure / "circuits").glob("circuit*.txt")):
        database_bits = int(path.stem.removeprefix("circuit").split("-")[0])
        jobs.append(
            (database_bits, path, figure / "Df" / path.name.replace("circuit", "Df", 1))
        )

    general = root / "generic"
    for path in sorted((general / "circuits").glob("circuit*.txt")):
        database_bits = int(path.stem.removeprefix("circuit").split("-")[0])
        jobs.append(
            (database_bits, path, general / "Df" / path.name.replace("circuit", "Df", 1))
        )

    return jobs


def update_d7_manifest(root: Path, output_counts: dict[str, int]) -> None:
    path = root / "generic" / "MANIFEST-D7.txt"
    lines = path.read_text(encoding="ascii").splitlines()
    records = (1 << 7) - 1
    current_ratio = ""
    updated: list[str] = []
    for line in lines:
        if line.startswith("accepted_output_records="):
            line = f"accepted_output_records={records // 4}..{3 * records // 4}"
        elif line.startswith("[") and line.endswith("]"):
            current_ratio = line[1:-1].replace(":", "_")
        elif line.startswith("output_records="):
            line = f"output_records={output_counts[current_ratio]}"
        updated.append(line)
    path.write_text("\n".join(updated) + "\n", encoding="ascii", newline="\n")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--test-data", type=Path, required=True)
    arguments = parser.parse_args()
    root = arguments.test_data.resolve()

    databases: dict[int, list[tuple[str, str]]] = {}
    for bits in range(3, 9):
        records = database(bits)
        databases[bits] = records
        write_records(root / "D" / f"binary_data{bits}.txt", records)

    d7_counts: dict[str, int] = {}
    jobs = circuit_jobs(root)
    for bits, circuit_path, output_path in jobs:
        layers = read_circuit(circuit_path)
        output = [
            record
            for record in databases[bits]
            if evaluate(layers, record[0] + record[1])
        ]
        write_records(output_path, output)
        if bits == 7 and output_path.parent.parent.name == "generic":
            ratio = output_path.stem.removeprefix("Df7-")
            d7_counts[ratio] = len(output)
    update_d7_manifest(root, d7_counts)

    print(f"databases={len(databases)}")
    print(f"expected_outputs={len(jobs)}")
    for bits, records in databases.items():
        print(f"D{bits}_records={len(records)} first={records[0][0]} last={records[-1][0]}")


if __name__ == "__main__":
    main()
