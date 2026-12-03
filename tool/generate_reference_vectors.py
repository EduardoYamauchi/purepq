#!/usr/bin/env python3
"""Regenerates test/support/reference_vectors.dart.

The vectors come from an independent implementation, `hashlib` (OpenSSL).
The Dart tests then check that this package produces the same bytes.

Usage: python3 -I tool/generate_reference_vectors.py
Requires Python 3 and nothing else.
"""

import hashlib
from pathlib import Path

OUTPUT = Path(__file__).resolve().parent.parent / "test" / "support" / "reference_vectors.dart"

HASH_LENGTHS = [0, 1, 3, 55, 56, 71, 72, 73, 111, 112, 113, 127, 128, 129,
                135, 136, 137, 167, 168, 169, 239, 240, 255, 256, 1000]
XOF_OUTPUT_LENGTH = 400


def pattern(length: int, seed: int) -> bytes:
    """Deterministic filler bytes. The Dart tests rebuild the same input."""
    return bytes((i * 131 + seed) & 0xFF for i in range(length))


def dart_map(name: str, doc: str, entries: dict) -> str:
    lines = [f"/// {doc}", f"const Map<int, String> {name} = {{"]
    for key, value in entries.items():
        lines.append(f"  {key}:\n      '{value}',")
    lines.append("};")
    return "\n".join(lines)


def main() -> None:
    parts = [
        "// GENERATED FILE. Do not edit by hand.",
        "// Regenerate with: python3 -I tool/generate_reference_vectors.py",
        "",
        "/// Output length used for the SHAKE reference vectors, in bytes.",
        f"const int xofOutputLength = {XOF_OUTPUT_LENGTH};",
        "",
    ]
    hashes = {
        "sha384Vectors": ("SHA-384 digests keyed by input length.", lambda d: hashlib.sha384(d).hexdigest()),
        "sha512Vectors": ("SHA-512 digests keyed by input length.", lambda d: hashlib.sha512(d).hexdigest()),
        "sha3With256Vectors": ("SHA3-256 digests keyed by input length.", lambda d: hashlib.sha3_256(d).hexdigest()),
        "sha3With512Vectors": ("SHA3-512 digests keyed by input length.", lambda d: hashlib.sha3_512(d).hexdigest()),
        "shake128Vectors": ("SHAKE128 outputs keyed by input length.", lambda d: hashlib.shake_128(d).hexdigest(XOF_OUTPUT_LENGTH)),
        "shake256Vectors": ("SHAKE256 outputs keyed by input length.", lambda d: hashlib.shake_256(d).hexdigest(XOF_OUTPUT_LENGTH)),
    }
    for name, (doc, function) in hashes.items():
        entries = {n: function(pattern(n, 7)) for n in HASH_LENGTHS}
        parts.append(dart_map(name, doc, entries))
        parts.append("")
    OUTPUT.write_text("\n".join(parts))
    print(f"Wrote {OUTPUT}")


if __name__ == "__main__":
    main()
