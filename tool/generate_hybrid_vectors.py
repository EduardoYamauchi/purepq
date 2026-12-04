#!/usr/bin/env python3
"""Regenerates test/support/hybrid_openssl_vectors.dart.

The vectors are exchanges of the hybrid SecP384r1MLKEM1024 between this
package and OpenSSL, an implementation written independently of it.
RFC 10024 has no test vectors, so these are the known answers of the
tests.

In one half OpenSSL plays the server: this package makes a client share
from fixed inputs, and OpenSSL answers it with a server share and computes
the shared secret. In the other half OpenSSL plays the client: it makes a
client share, this package answers from fixed inputs, and OpenSSL computes
the shared secret from the answer. The secrets in the file are the ones
OpenSSL computed.

OpenSSL chooses its own randomness, so a new run writes different vectors.

Usage:

    python3 -I tool/generate_hybrid_vectors.py \\
        --libcrypto /opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib \\
        [--dart dart]

Requires Python 3, the Dart SDK and the libcrypto of OpenSSL 3.5 or later,
the first release with this group.
"""

import argparse
import ctypes
import hashlib
import subprocess
from ctypes import POINTER, byref, c_char_p, c_int, c_size_t, c_void_p, create_string_buffer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "test" / "support" / "hybrid_openssl_vectors.dart"
GROUP = b"SecP384r1MLKEM1024"
COUNT = 3

# EVP_PKEY_PUBLIC_KEY and OSSL_PARAM_OCTET_STRING of the OpenSSL headers.
PUBLIC_KEY_SELECTION = 0x86
OCTET_STRING = 5


class OsslParam(ctypes.Structure):
    _fields_ = [
        ("key", c_char_p),
        ("data_type", ctypes.c_uint),
        ("data", c_void_p),
        ("data_size", c_size_t),
        ("return_size", c_size_t),
    ]


class OpenSsl:
    """The few functions of libcrypto that the exchange needs."""

    def __init__(self, path: str) -> None:
        lib = ctypes.CDLL(path)
        lib.OpenSSL_version.restype = c_char_p
        lib.OpenSSL_version_num.restype = ctypes.c_ulong
        lib.EVP_PKEY_CTX_new_from_name.restype = c_void_p
        lib.EVP_PKEY_CTX_new_from_name.argtypes = [c_void_p, c_char_p, c_char_p]
        lib.EVP_PKEY_CTX_new_from_pkey.restype = c_void_p
        lib.EVP_PKEY_CTX_new_from_pkey.argtypes = [c_void_p, c_void_p, c_char_p]
        lib.EVP_PKEY_keygen_init.argtypes = [c_void_p]
        lib.EVP_PKEY_generate.argtypes = [c_void_p, POINTER(c_void_p)]
        lib.EVP_PKEY_get1_encoded_public_key.restype = c_size_t
        lib.EVP_PKEY_get1_encoded_public_key.argtypes = [c_void_p, POINTER(c_void_p)]
        lib.EVP_PKEY_fromdata_init.argtypes = [c_void_p]
        lib.EVP_PKEY_fromdata.argtypes = [c_void_p, POINTER(c_void_p), c_int, POINTER(OsslParam)]
        lib.EVP_PKEY_encapsulate_init.argtypes = [c_void_p, c_void_p]
        lib.EVP_PKEY_encapsulate.argtypes = [
            c_void_p, c_char_p, POINTER(c_size_t), c_char_p, POINTER(c_size_t),
        ]
        lib.EVP_PKEY_decapsulate_init.argtypes = [c_void_p, c_void_p]
        lib.EVP_PKEY_decapsulate.argtypes = [
            c_void_p, c_char_p, POINTER(c_size_t), c_char_p, c_size_t,
        ]
        self.lib = lib
        self.version = lib.OpenSSL_version(0).decode()
        if lib.OpenSSL_version_num() < 0x30500000:
            raise SystemExit(f"{self.version} is older than OpenSSL 3.5.")

    @staticmethod
    def _check(result: int, what: str) -> None:
        if result != 1:
            raise SystemExit(f"OpenSSL failed: {what}")

    def generate(self) -> c_void_p:
        context = self.lib.EVP_PKEY_CTX_new_from_name(None, GROUP, None)
        self._check(self.lib.EVP_PKEY_keygen_init(context), "keygen_init")
        key = c_void_p()
        self._check(self.lib.EVP_PKEY_generate(context, byref(key)), "generate")
        return key

    def public_share(self, key: c_void_p) -> bytes:
        out = c_void_p()
        length = self.lib.EVP_PKEY_get1_encoded_public_key(key, byref(out))
        if length == 0:
            raise SystemExit("OpenSSL failed: get1_encoded_public_key")
        return ctypes.string_at(out, length)

    def import_share(self, share: bytes) -> c_void_p:
        context = self.lib.EVP_PKEY_CTX_new_from_name(None, GROUP, None)
        self._check(self.lib.EVP_PKEY_fromdata_init(context), "fromdata_init")
        buffer = create_string_buffer(share, len(share))
        params = (OsslParam * 2)()
        params[0] = OsslParam(
            b"pub", OCTET_STRING, ctypes.cast(buffer, c_void_p), len(share),
            c_size_t(-1).value,
        )
        params[1] = OsslParam(None, 0, None, 0, 0)
        key = c_void_p()
        self._check(
            self.lib.EVP_PKEY_fromdata(context, byref(key), PUBLIC_KEY_SELECTION, params),
            "fromdata",
        )
        return key

    def encapsulate(self, key: c_void_p) -> tuple[bytes, bytes]:
        context = self.lib.EVP_PKEY_CTX_new_from_pkey(None, key, None)
        self._check(self.lib.EVP_PKEY_encapsulate_init(context, None), "encapsulate_init")
        share_length, secret_length = c_size_t(), c_size_t()
        self._check(
            self.lib.EVP_PKEY_encapsulate(
                context, None, byref(share_length), None, byref(secret_length)
            ),
            "encapsulate lengths",
        )
        share = create_string_buffer(share_length.value)
        secret = create_string_buffer(secret_length.value)
        self._check(
            self.lib.EVP_PKEY_encapsulate(
                context, share, byref(share_length), secret, byref(secret_length)
            ),
            "encapsulate",
        )
        return share.raw[: share_length.value], secret.raw[: secret_length.value]

    def decapsulate(self, key: c_void_p, share: bytes) -> bytes:
        context = self.lib.EVP_PKEY_CTX_new_from_pkey(None, key, None)
        self._check(self.lib.EVP_PKEY_decapsulate_init(context, None), "decapsulate_init")
        secret_length = c_size_t()
        self._check(
            self.lib.EVP_PKEY_decapsulate(context, None, byref(secret_length), share, len(share)),
            "decapsulate length",
        )
        secret = create_string_buffer(secret_length.value)
        self._check(
            self.lib.EVP_PKEY_decapsulate(context, secret, byref(secret_length), share, len(share)),
            "decapsulate",
        )
        return secret.raw[: secret_length.value]


def fixed_input(index: int, label: str, length: int) -> bytes:
    """An input of this package, derived from a label so that it is fixed."""
    text = f"purepq SecP384r1MLKEM1024 vector {index} {label}".encode()
    return hashlib.shake_256(text).digest(length)


def private_key(index: int, label: str) -> bytes:
    """A P-384 private key. Clearing the top bit keeps it below the order."""
    key = bytearray(fixed_input(index, label, 48))
    key[0] &= 0x7F
    return bytes(key)


def dart_tool(dart: str, *arguments: str) -> list[str]:
    result = subprocess.run(
        [dart, "run", "tool/hybrid_shares.dart", *arguments],
        cwd=ROOT, check=True, capture_output=True, text=True,
    )
    return result.stdout.split()


def record(fields: dict[str, bytes]) -> str:
    lines = ["  ("]
    for name, value in fields.items():
        lines.append(f"    {name}:\n        '{value.hex()}',")
    lines.append("  ),")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--libcrypto", required=True)
    parser.add_argument("--dart", default="dart")
    arguments = parser.parse_args()
    openssl = OpenSsl(arguments.libcrypto)

    as_server, as_client = [], []
    for index in range(COUNT):
        ecdh = private_key(index, "client ecdh")
        d = fixed_input(index, "d", 32)
        z = fixed_input(index, "z", 32)
        (client_share,) = dart_tool(arguments.dart, "client", ecdh.hex(), d.hex(), z.hex())
        client_share = bytes.fromhex(client_share)
        server_share, secret = openssl.encapsulate(openssl.import_share(client_share))
        as_server.append(record({
            "ecdhPrivateKey": ecdh, "d": d, "z": z, "clientShare": client_share,
            "serverShare": server_share, "sharedSecret": secret,
        }))

        key = openssl.generate()
        client_share = openssl.public_share(key)
        ecdh = private_key(index, "server ecdh")
        m = fixed_input(index, "m", 32)
        server_share, _ = dart_tool(
            arguments.dart, "respond", client_share.hex(), ecdh.hex(), m.hex()
        )
        server_share = bytes.fromhex(server_share)
        secret = openssl.decapsulate(key, server_share)
        as_client.append(record({
            "clientShare": client_share, "ecdhPrivateKey": ecdh, "m": m,
            "serverShare": server_share, "sharedSecret": secret,
        }))

    parts = [
        "// GENERATED FILE. Do not edit by hand.",
        "// Regenerate with: python3 -I tool/generate_hybrid_vectors.py",
        "//",
        "// Exchanges of the hybrid SecP384r1MLKEM1024 between this package and",
        f"// {openssl.version}.",
        "// Every shared secret in this file was computed by OpenSSL.",
        "",
        "/// The version of OpenSSL that took part in the exchanges.",
        f"const String hybridOpensslVersion = '{openssl.version}';",
        "",
        "/// Exchanges in which OpenSSL played the server. This package made",
        "/// the client share from the three inputs, OpenSSL answered with the",
        "/// server share and computed the shared secret.",
        "const List<",
        "  ({",
        "    String ecdhPrivateKey,",
        "    String d,",
        "    String z,",
        "    String clientShare,",
        "    String serverShare,",
        "    String sharedSecret,",
        "  })",
        ">",
        "opensslAsServer = [",
        *as_server,
        "];",
        "",
        "/// Exchanges in which OpenSSL played the client. OpenSSL made the",
        "/// client share, this package answered from the two inputs, and",
        "/// OpenSSL computed the shared secret from the server share.",
        "const List<",
        "  ({",
        "    String clientShare,",
        "    String ecdhPrivateKey,",
        "    String m,",
        "    String serverShare,",
        "    String sharedSecret,",
        "  })",
        ">",
        "opensslAsClient = [",
        *as_client,
        "];",
        "",
    ]
    OUTPUT.write_text("\n".join(parts), encoding="utf-8")
    subprocess.run([arguments.dart, "format", str(OUTPUT)], check=True, capture_output=True)
    print(f"Wrote {OUTPUT.relative_to(ROOT)} with {openssl.version}")


if __name__ == "__main__":
    main()
