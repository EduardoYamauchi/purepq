#!/usr/bin/env python3
"""Regenerates test/support/openssl_key_files.dart.

For each parameter set of ML-KEM and ML-DSA, OpenSSL derives a key pair
from a fixed seed and writes it in every form of RFC 9935 and RFC 9881:
the public key file, the private key file with the seed, with the expanded
key and with both, and the private key in PEM. The script records the
SHA-256 of each file. The tests build the same files with this package and
compare the digests, so CI checks the encoding against OpenSSL without
running it.

Needs the `openssl` command line tool, version 3.5 or later:

    python3 -I tool/generate_key_file_vectors.py [--openssl PATH] [--dart PATH]
"""

import argparse
import hashlib
import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "test" / "support" / "openssl_key_files.dart"

# Name, seed length, OpenSSL provider parameter for the output forms.
SETS = [
    ("ML-KEM-512", 64, "ml-kem"),
    ("ML-KEM-768", 64, "ml-kem"),
    ("ML-KEM-1024", 64, "ml-kem"),
    ("ML-DSA-44", 32, "ml-dsa"),
    ("ML-DSA-65", 32, "ml-dsa"),
    ("ML-DSA-87", 32, "ml-dsa"),
]

FORMS = [("seedOnly", "seed-only"), ("expandedOnly", "priv-only"), ("both", "seed-priv")]


def seed_for(index: int, length: int) -> bytes:
    """A fixed seed that differs for each parameter set."""
    return hashlib.sha256(f"purepq key file vector {index}".encode()).digest() * (length // 32)


def run(openssl: str, *arguments: str) -> bytes:
    result = subprocess.run([openssl, *arguments], check=True, capture_output=True)
    return result.stdout


def digest(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--dart", default="dart")
    arguments = parser.parse_args()
    openssl = arguments.openssl
    version = run(openssl, "version").decode().split(" (")[0].strip()

    records = []
    with tempfile.TemporaryDirectory() as directory:
        work = pathlib.Path(directory)
        for index, (name, seed_length, provider) in enumerate(SETS):
            seed = seed_for(index, seed_length)
            key = work / f"{index}.der"
            run(openssl, "genpkey", "-algorithm", name, "-pkeyopt", f"hexseed:{seed.hex()}",
                "-outform", "DER", "-out", str(key))
            fields = {"name": name, "seed": seed.hex()}
            public = work / f"{index}_public.der"
            run(openssl, "pkey", "-inform", "DER", "-in", str(key), "-pubout",
                "-outform", "DER", "-out", str(public))
            fields["publicKeyDer"] = digest(public)
            for field, form in FORMS:
                path = work / f"{index}_{form}.der"
                run(openssl, "pkey", "-inform", "DER", "-in", str(key), "-outform", "DER",
                    "-out", str(path), "-provparam", f"{provider}.output_formats={form}")
                fields[field] = digest(path)
            pem = work / f"{index}_seed.pem"
            run(openssl, "pkey", "-inform", "DER", "-in", str(key), "-out", str(pem),
                "-provparam", f"{provider}.output_formats=seed-only")
            fields["seedOnlyPem"] = digest(pem)
            records.append(fields)

    lines = [
        "// GENERATED FILE. Do not edit by hand.",
        "// Regenerate with: python3 -I tool/generate_key_file_vectors.py",
        "//",
        f"// Key files written by {version} from fixed seeds. Each digest is",
        "// the SHA-256 of a file OpenSSL wrote.",
        "",
        "/// The version of OpenSSL that wrote the files.",
        f"const String keyFileOpensslVersion = '{version}';",
        "",
        "/// One key pair in every form, as digests of the files of OpenSSL.",
        "const List<",
        "  ({",
        "    String name,",
        "    String seed,",
        "    String publicKeyDer,",
        "    String seedOnly,",
        "    String expandedOnly,",
        "    String both,",
        "    String seedOnlyPem,",
        "  })",
        ">",
        "opensslKeyFiles = [",
    ]
    for fields in records:
        lines.append("  (")
        for key, value in fields.items():
            lines.append(f"    {key}: '{value}',")
        lines.append("  ),")
    lines.append("];")
    OUTPUT.write_text("\n".join(lines) + "\n")
    subprocess.run([arguments.dart, "format", str(OUTPUT)], check=True, capture_output=True)
    print(f"Wrote {OUTPUT.relative_to(ROOT)} with {version}")


if __name__ == "__main__":
    main()
