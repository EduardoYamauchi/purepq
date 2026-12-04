// Known answers that do not need the vector files.
//
// The NIST ACVP and Wycheproof vectors are left out of the published
// package to keep it small, and the tests that read them skip themselves
// when the files are absent. This test pins the SHA-384 digest of the
// output of every operation for fixed inputs, so that the package is still
// checked against known answers when it is tested from the pub cache, on
// every platform. The digests were produced on the Dart VM by
// `tool/print_portable_kat.dart`, where the vector tests pass.

import 'package:purepq/purepq.dart';
import 'package:purepq/src/hybrid/secp384r1_ml_kem_1024_internal.dart';
import 'package:purepq/src/internal/sha2.dart';
import 'package:purepq/src/mlkem/ml_kem_internal.dart';
import 'package:purepq/src/mlkem/params.dart';
import 'package:test/test.dart';

import 'support/hex.dart';

const _expected = {
  'ML-KEM-512': {
    'encapsulationKey':
        '16a0444937923dc4e73ee00a53eb88f0c63add62837b3b44359ce2e8a2544887'
        'a0c0c5e64753b94f005d9ace07dc07e2',
    'decapsulationKey':
        '57ba0fbd999a8b96c3cf9a60d523a828eb1b5ec509e816a72c48123d89fdcbc4'
        'f4f6c01d86bba5ed82228cc4037ea0c5',
    'ciphertext':
        'bd51b4bec4f89e98310c24ce3e50337beb33d6d783f182881a6a42bf208d478e'
        '671ea876bc5c854487551223e601885d',
    'sharedSecret':
        'd6dd080f359271829cfcc6e2df1ec560768e3351b349e20e107554b76a0fadbf'
        '52e191560dcfb874b17e09d7624ef602',
  },
  'ML-KEM-768': {
    'encapsulationKey':
        '7d1c78402a853b28b77c8ae04720aa793495d133bd79116862e765dd53a8472a'
        'fb635f3b1fe1ec4af4890ce51ba336ee',
    'decapsulationKey':
        '453dc595a54925cbb304da54945ca7e59c8006433b03344e005ea45ec584c8e8'
        'd53215106b3a51c63accdee772dae350',
    'ciphertext':
        '2324349e80fa4f0b203573b208ef6c0fa73fdc0b7246d52f6a50663dfd928bba'
        '28df68f4967d7a6b73dcbf464916b6d9',
    'sharedSecret':
        'af8540bfd87b7d7ba44aa33a8d999a3a31a6c6d6861cc0094a32092e2d871ba6'
        'f83b103837ce8eb23f5129e53da64c83',
  },
  'ML-KEM-1024': {
    'encapsulationKey':
        'ec8591353599efde3506cc6f84e3287c2b2e1fa5d73851fe651c9f5abf2071ea'
        '794913c42340e485fa08e7760f0500a1',
    'decapsulationKey':
        '3874e660c71702761356f94e084ecf5c44a3accff23e51f0315099ef187da8e0'
        '24cf35197d568c1ac7d46daf53da08b7',
    'ciphertext':
        '95a4bc1ea663c6b6cceea30d225337e4d775c6308b7ae4c02eeb4169fe8083bf'
        '4e7ff2e882c5e6a5e817252a2e810a43',
    'sharedSecret':
        '5859ce26d3c656398e424235e0b457b0e269b5b67b6ad72b0372b6fa14988f2d'
        'fcd23c01050bd62a7d8508a0eba4526b',
  },
  'ML-DSA-44': {
    'publicKey':
        'a4eca4aa8ec61241958dc436c9cf2698be400d01cd3ca7a2dfb2e0ca5febf2aa'
        'a0de634dbc5fc496622134179b816338',
    'privateKey':
        'e1246979a6a5952947f9f75eaff2684652ed98b23b0eebf48c2592609db10f3e'
        '29d5685bea87575462674664015f9bb5',
    'signature':
        '35de9efc0b099817cda3e84c82807d59322d1bfb591148b9bdfe93215b5bf5e4'
        'ec3392f960ddc5ef1c92ffadfbdc3ccc',
  },
  'ML-DSA-65': {
    'publicKey':
        '5d45be1da41d1063b632567390bf922acf39cbf15dbbaa73ab0b423b34c76edb'
        'aaa5e1fc2d36b5727a5d04545c3d0afe',
    'privateKey':
        'd78002edbe1e751120f0cf2dc6f96744536f62cd1f31b7d1045361446b2e4819'
        '60813eef86f08ab6529034ad6265a104',
    'signature':
        '731cdc593713be1c900e6f4d55df154af072839d813f082bed9a1ad2eef2ed21'
        'abcdbe25d84f82778f8b007922b43899',
  },
  'ML-DSA-87': {
    'publicKey':
        '826fed357186e1439a60b6284eeb6191121d26e93ad574824aaa03b1ee01e959'
        'afab15b079bdec42de75b98bb72191d4',
    'privateKey':
        'e14ee29ad71f30ffdccb9a746f3a8e7eb9bfc0d1ef87c605ab4dc1e4bb7120f1'
        '01da12be962aca6b99dfe064de4e005a',
    'signature':
        '9e2087fcbecdf4e2ae13000acd38678537441883df2f9b35b84d453358284639'
        'fab1686a7359d1a34a99f4ce1b4beba9',
  },
  'SecP384r1MLKEM1024': {
    'clientShare':
        '3fefb70cce4027e3380224a4d6c7c3943668f29e07a36ff61d0eefd087a7bd99'
        '18381f18e54e3d02cadf8b710da2ddf3',
    'decapsulationKey':
        '94c78550c6a7b1ef8f554c442643557b0b030474d1c28abf5f8443fa63490ff4'
        'c27ac8b072dfa7508fe895594c3fb7b5',
    'serverShare':
        'f5c23b3a68b51eec3742ea9ac270c50efd67b6e23273f720800e4dec2a15e719'
        'c65b7ba6338f6d25eedd9a938818c092',
    'sharedSecret':
        '7db020b62abd36de966a9efdaf902f9654f8b8bf8efac867be4f7a58fd21c663'
        'fa6fdb699b6aaf414d0a3ca98b22a38b',
  },
};

String _digest(List<int> bytes) => hexEncode(Sha384.hash(bytes));

void main() {
  group('portable known answers', () {
    for (var i = 0; i < MlKem.values.length; i++) {
      final kem = MlKem.values[i];
      test(kem.name, () {
        final expected = _expected[kem.name]!;
        final keyPair = kem.keyPairFromSeed(pattern(64, 11));
        expect(_digest(keyPair.encapsulationKey), expected['encapsulationKey']);
        expect(_digest(keyPair.decapsulationKey), expected['decapsulationKey']);

        final (sharedSecret, ciphertext) = MlKemInternal.encapsulate(
          KemParameters.values[i],
          keyPair.encapsulationKey,
          pattern(32, 12),
        );
        expect(_digest(ciphertext), expected['ciphertext']);
        expect(_digest(sharedSecret), expected['sharedSecret']);
        expect(
          kem.decapsulate(keyPair.decapsulationKey, ciphertext),
          sharedSecret,
        );
      });
    }

    for (final dsa in MlDsa.values) {
      test(dsa.name, () {
        final expected = _expected[dsa.name]!;
        final keyPair = dsa.keyPairFromSeed(pattern(32, 13));
        expect(_digest(keyPair.publicKey), expected['publicKey']);
        expect(_digest(keyPair.privateKey), expected['privateKey']);

        final signature = dsa.sign(
          keyPair.privateKey,
          pattern(100, 14),
          context: pattern(10, 15),
          deterministic: true,
        );
        expect(_digest(signature), expected['signature']);
        expect(
          dsa.verify(
            keyPair.publicKey,
            pattern(100, 14),
            signature,
            context: pattern(10, 15),
          ),
          isTrue,
        );
      });
    }

    test(SecP384r1MlKem1024.name, () {
      final expected = _expected[SecP384r1MlKem1024.name]!;
      final (
        clientShare,
        decapsulationKey,
      ) = SecP384r1MlKem1024Internal.clientKey(
        pattern(48, 16),
        pattern(32, 17),
        pattern(32, 18),
      );
      expect(_digest(clientShare), expected['clientShare']);
      expect(_digest(decapsulationKey), expected['decapsulationKey']);

      final (serverShare, sharedSecret) = SecP384r1MlKem1024Internal.respond(
        clientShare,
        pattern(48, 19),
        pattern(32, 20),
      );
      expect(_digest(serverShare), expected['serverShare']);
      expect(_digest(sharedSecret), expected['sharedSecret']);
      expect(
        SecP384r1MlKem1024Internal.finish(
          pattern(48, 16),
          decapsulationKey,
          serverShare,
        ),
        sharedSecret,
      );
    });

    test('the digests of each parameter set are distinct', () {
      final all = [for (final values in _expected.values) ...values.values];
      expect(all.toSet(), hasLength(all.length));
      expect(all, hasLength(3 * 4 + 3 * 3 + 4));
    });
  });
}
