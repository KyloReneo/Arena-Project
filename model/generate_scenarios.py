import csv
import itertools
import random
from pathlib import Path

from lifecycle import ArenaModel, LifecycleError


OPERATIONS = [
    "allocate",
    "publish",
    "acquire",
    "release",
    "begin_pending",
    "finish_pending",
    "retire",
    "reclaim"
]


def execute_sequence(sequence):
    model = ArenaModel(page_count=2)
    generation = None

    for operation in sequence:
        try:
            if operation == "allocate":
                generation = model.allocate(0)

            elif generation is None:
                return False

            elif operation == "publish":
                model.publish(0, generation)

            elif operation == "acquire":
                model.acquire(0, generation)

            elif operation == "release":
                model.release(0, generation)

            elif operation == "begin_pending":
                model.begin_pending(0, generation)

            elif operation == "finish_pending":
                model.finish_pending(0, generation)

            elif operation == "retire":
                model.retire(0, generation)

            elif operation == "reclaim":
                model.reclaim(0, generation)

        except LifecycleError:
            return False

    return True


def main():
    output = Path("results")
    output.mkdir(exist_ok=True)

    valid = []
    invalid = []

    for length in range(1, 7):
        for sequence in itertools.product(
            OPERATIONS, repeat=length
        ):
            if execute_sequence(sequence):
                valid.append(sequence)
            else:
                invalid.append(sequence)

    rng = random.Random(42)

    # Deterministic baseline for comparison.
    sample_size = min(1000, len(valid) + len(invalid))

    random_sample = rng.sample(
        valid + invalid,
        sample_size
    )

    with (output / "scenarios.csv").open(
        "w", newline="", encoding="utf-8"
    ) as f:
        writer = csv.writer(f)

        writer.writerow([
            "scenario_id",
            "operations",
            "valid"
        ])

        for i, sequence in enumerate(valid, 1):
            writer.writerow([
                i,
                "|".join(sequence),
                1
            ])

    with (output / "random_baseline.csv").open(
        "w", newline="", encoding="utf-8"
    ) as f:
        writer = csv.writer(f)

        writer.writerow([
            "scenario_id",
            "operations",
            "valid"
        ])

        for i, sequence in enumerate(random_sample, 1):
            writer.writerow([
                i,
                "|".join(sequence),
                int(execute_sequence(sequence))
            ])

    print("Valid sequences:", len(valid))
    print("Invalid sequences:", len(invalid))
    print("Random sample:", len(random_sample))


if __name__ == "__main__":
    main()
