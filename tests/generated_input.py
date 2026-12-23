"""Seeded generated input for the parser tests."""

from __future__ import annotations

import contextlib
import random
from collections.abc import Iterator

SEED = 329


def random_bytes(rng: random.Random, max_length: int) -> bytes:
    return rng.randbytes(rng.randint(0, max_length))


def mutate(rng: random.Random, message: bytes) -> bytes:
    """Change, remove or repeat one to three single bytes of a message."""

    out = bytearray(message)
    for _ in range(rng.randint(1, 3)):
        if not out:
            break
        index = rng.randrange(len(out))
        match rng.choice(("change", "remove", "repeat")):
            case "change":
                out[index] = rng.randrange(256)
            case "remove":
                del out[index]
            case "repeat":
                out.insert(index, out[index])
    return bytes(out)


@contextlib.contextmanager
def printing_input_on_failure(case: int, value: object) -> Iterator[None]:
    """Print the input of a case that does not complete, without catching anything."""

    completed = False
    try:
        yield
        completed = True
    finally:
        if not completed:
            print(f"failing input: seed={SEED} case={case}: {value!r}")
