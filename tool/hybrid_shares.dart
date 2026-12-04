// Prints shares of the hybrid SecP384r1MLKEM1024 for inputs given on the
// command line, in hexadecimal. `tool/generate_hybrid_vectors.py` calls it
// to exchange shares with OpenSSL.
//
//   dart run tool/hybrid_shares.dart client <ecdh private key> <d> <z>
//
// prints the client share.
//
//   dart run tool/hybrid_shares.dart respond <client share> \
//       <ecdh private key> <m>
//
// prints the server share and, on a second line, the shared secret.

import 'dart:io';
import 'dart:typed_data';

import 'package:purepq/src/hybrid/secp384r1_ml_kem_1024_internal.dart';

Uint8List _decode(String hex) => Uint8List.fromList([
  for (var i = 0; i < hex.length; i += 2)
    int.parse(hex.substring(i, i + 2), radix: 16),
]);

String _encode(Uint8List bytes) =>
    bytes.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();

void main(List<String> arguments) {
  switch (arguments) {
    case ['client', final ecdh, final d, final z]:
      final (share, _) = SecP384r1MlKem1024Internal.clientKey(
        _decode(ecdh),
        _decode(d),
        _decode(z),
      );
      stdout.writeln(_encode(share));
    case ['respond', final clientShare, final ecdh, final m]:
      final (share, sharedSecret) = SecP384r1MlKem1024Internal.respond(
        _decode(clientShare),
        _decode(ecdh),
        _decode(m),
      );
      stdout
        ..writeln(_encode(share))
        ..writeln(_encode(sharedSecret));
    default:
      stderr.writeln('See the header of tool/hybrid_shares.dart.');
      exitCode = 64;
  }
}
