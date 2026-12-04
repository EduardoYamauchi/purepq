"""Writes test/support/rfc9964_examples.dart from the text of RFC 9964.

Appendix A.1 of RFC 9964 holds one JOSE example for each ML-DSA parameter
set: a seed, the JSON Web Key made from it and a JSON Web Signature. This
script copies them into a Dart file without changing a character.

Usage, from the root of the package:

    curl -o rfc9964.txt https://www.rfc-editor.org/rfc/rfc9964.txt
    python3 tool/import_rfc9964_examples.py rfc9964.txt

The script uses the standard library only.
"""

import json
import sys
import textwrap

OUTPUT = "test/support/rfc9964_examples.dart"

HEADER = """\
// The JOSE examples of RFC 9964, appendix A.1, one for each ML-DSA
// parameter set: a seed in hex, the JSON Web Key made from it and a JSON
// Web Signature made with it.
//
// Written by tool/import_rfc9964_examples.py. Do not edit by hand.

/// One example of RFC 9964, appendix A.1.
typedef Rfc9964Example = ({
  String algorithm,
  String seedHex,
  String keyId,
  String publicKey,
  String privateKey,
  String jws,
});

/// The payload that every example signs.
const String rfc9964Payload =
    'It\\u2019s a dangerous business, Frodo, going out your door.';

/// The three examples, in the order of the RFC.
const List<Rfc9964Example> rfc9964Examples = [
"""


def examples(text):
    """Returns the JSON objects between the headings A.1 and A.2."""
    lines = text.splitlines()
    start = lines.index("A.1.  JOSE")
    end = lines.index("A.2.  COSE")
    blocks = []
    current = None
    for line in lines[start + 1 : end]:
        if line == "{":
            current = [line]
        elif current is not None:
            # The RFC wraps long strings, and a continuation line starts in
            # the first column. Every other line of an example is indented.
            if line[:1] in (" ", "}"):
                current.append(line)
            else:
                current[-1] += line
            if line == "}":
                blocks.append(json.loads("\n".join(current)))
                current = None
    return blocks


def dart_string(value, indent):
    parts = textwrap.wrap(value, 70) or [""]
    return "\n".join(f"{indent}'{part}'" for part in parts)


def main():
    with open(sys.argv[1], encoding="utf-8") as source:
        blocks = examples(source.read())
    if len(blocks) != 3:
        sys.exit(f"Expected 3 examples, found {len(blocks)}")
    out = [HEADER]
    for block in blocks:
        jwk = block["jwk"]
        out.append("  (\n")
        for name, value in (
            ("algorithm", jwk["alg"]),
            ("seedHex", block["priv"]),
            ("keyId", jwk["kid"]),
            ("publicKey", jwk["pub"]),
            ("privateKey", jwk["priv"]),
            ("jws", block["jws"]),
        ):
            out.append(f"    {name}:\n{dart_string(value, '        ')},\n")
        out.append("  ),\n")
    out.append("];\n")
    with open(OUTPUT, "w", encoding="utf-8") as target:
        target.write("".join(out))
    print(f"Wrote {OUTPUT}.")


if __name__ == "__main__":
    main()
