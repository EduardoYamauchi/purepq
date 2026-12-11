// A statistical timing check in the style of dudect (Reparaz, Balasch and
// Verbauwhede, "Dude, is my code constant time?", 2016).
//
// Each case times one operation on two classes of input that differ only in
// secret data. The classes are interleaved at random, the slowest five
// percent of all measurements are dropped to remove interruptions, and
// Welch's t-test compares the two means. A large |t| says the running time
// depends on the class.
//
// Passing does not prove that the code is constant-time. It says that this
// machine, with this compiler and this number of samples, could not tell the
// classes apart. The control case uses a comparison that stops at the first
// difference, to show that the method detects a real leak.
//
// Compile it ahead of time for stable numbers:
//
//   dart compile exe tool/timing_check.dart -o timing_check
//   ./timing_check
//
// The exit code is 1 if a case is flagged or the control is not.
//
// `./timing_check --diagnose` measures the cases that a run has flagged so
// far five times each, next to variations that narrow down where a
// difference comes from. It always exits with 0.

import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:purepq/purepq.dart';
import 'package:purepq/src/internal/base64.dart';
import 'package:purepq/src/internal/base64url.dart';
import 'package:purepq/src/internal/bytes.dart';
import 'package:purepq/src/mldsa/field.dart';
import 'package:purepq/src/mldsa/ntt.dart';
import 'package:purepq/src/mldsa/params.dart';
import 'package:purepq/src/mldsa/rounding.dart';
import 'package:purepq/src/mlkem/field.dart';
import 'package:purepq/src/mlkem/k_pke.dart';
import 'package:purepq/src/mlkem/ntt.dart';
import 'package:purepq/src/mlkem/params.dart';
import 'package:purepq/src/p384/curve.dart';
import 'package:purepq/src/p384/ecdh.dart';
import 'package:purepq/src/p384/field.dart';

/// |t| at or above this value flags a case, the threshold dudect uses.
const double threshold = 4.5;

/// Keeps results alive so the compiler cannot drop the timed work.
int sink = 0;

final Random random = Random(20261203);

Uint8List randomBytes(int length) =>
    Uint8List.fromList(List<int>.generate(length, (_) => random.nextInt(256)));

/// One timing experiment.
final class TimingCase {
  TimingCase(
    this.name, {
    required this.classA,
    required this.classB,
    required this.samples,
    required this.prepare,
    required this.run,
    this.isControl = false,
    this.isPublic = false,
  });

  final String name;
  final String classA;
  final String classB;
  final int samples;

  /// Loads the input for one measurement of class 0 or 1. Not timed. Both
  /// classes do the same work here and end up in the same buffers, so the
  /// state of the processor caches is the same when the timing starts.
  final void Function(int inputClass) prepare;

  /// The timed operation.
  final void Function() run;

  /// A control is expected to be flagged.
  final bool isControl;

  /// The classes differ in public data only. The result is printed for
  /// information and does not affect the exit code.
  final bool isPublic;
}

final class TimingResult {
  TimingResult(this.meanA, this.meanB, this.t);

  final double meanA;
  final double meanB;
  final double t;
}

TimingResult measure(TimingCase timingCase) {
  final clock = Stopwatch()..start();
  final ticks = <List<int>>[<int>[], <int>[]];

  // Warm up both classes before measuring.
  for (var i = 0; i < timingCase.samples ~/ 10; i++) {
    timingCase.prepare(i & 1);
    timingCase.run();
  }
  for (var i = 0; i < timingCase.samples; i++) {
    final inputClass = random.nextInt(2);
    timingCase.prepare(inputClass);
    final start = clock.elapsedTicks;
    timingCase.run();
    ticks[inputClass].add(clock.elapsedTicks - start);
  }

  final pooled = [...ticks[0], ...ticks[1]]..sort();
  final cutoff = pooled[(pooled.length * 0.95).floor()];
  final a = ticks[0].where((value) => value <= cutoff).toList();
  final b = ticks[1].where((value) => value <= cutoff).toList();

  final meanA = _mean(a);
  final meanB = _mean(b);
  final standardError = sqrt(
    _variance(a, meanA) / a.length + _variance(b, meanB) / b.length,
  );
  final t = standardError == 0 ? 0.0 : (meanA - meanB) / standardError;
  return TimingResult(meanA, meanB, t);
}

double _mean(List<int> values) =>
    values.fold<int>(0, (sum, value) => sum + value) / values.length;

double _variance(List<int> values, double mean) =>
    values.fold<double>(
      0,
      (sum, value) => sum + (value - mean) * (value - mean),
    ) /
    (values.length - 1);

/// A comparison that returns at the first difference. This is the leak the
/// method must be able to see.
bool leakyEquals(Uint8List a, Uint8List b) {
  for (var i = 0; i < a.length; i++) {
    if (a[i] != b[i]) return false;
  }
  return true;
}

List<TimingCase> buildCases() {
  final cases = <TimingCase>[];

  for (var set = 0; set < MlKem.values.length; set++) {
    final kem = MlKem.values[set];
    final parameters = KemParameters.values[set];

    // Decapsulation: a valid ciphertext against a tampered one, which takes
    // the implicit rejection path.
    {
      final keys = kem.generateKeyPair();
      final valid = [
        for (var i = 0; i < 32; i++)
          kem.encapsulate(keys.encapsulationKey).ciphertext,
      ];
      final tampered = [
        for (final ciphertext in valid)
          Uint8List.fromList(ciphertext)
            ..[random.nextInt(ciphertext.length)] ^= 1 << random.nextInt(8),
      ];
      final ciphertext = Uint8List(kem.ciphertextLength);
      cases.add(
        TimingCase(
          '${kem.name} decapsulate',
          classA: 'valid ciphertext',
          classB: 'tampered ciphertext',
          samples: 6000,
          prepare: (inputClass) => ciphertext.setAll(
            0,
            (inputClass == 0 ? valid : tampered)[random.nextInt(32)],
          ),
          run: () {
            sink ^= kem.decapsulate(keys.decapsulationKey, ciphertext)[0];
          },
        ),
      );
    }

    final pairs = [for (var i = 0; i < 33; i++) kem.generateKeyPair()];

    // The part of decapsulation that uses the secret key: K-PKE decryption
    // of one ciphertext under one fixed key against many random keys.
    {
      final ciphertext = kem.encapsulate(pairs[0].encapsulationKey).ciphertext;
      final key = Uint8List(parameters.pkeDecryptionKeyLength);
      cases.add(
        TimingCase(
          '${kem.name} decryption with the secret key',
          classA: 'one fixed key',
          classB: 'random keys',
          samples: 20000,
          prepare: (inputClass) {
            final index = 1 + random.nextInt(32);
            key.setRange(
              0,
              key.length,
              pairs[inputClass == 0 ? 0 : index].decapsulationKey,
            );
          },
          run: () {
            sink ^= KPke.decrypt(parameters, key, ciphertext)[0];
          },
        ),
      );
    }

    // The part of encapsulation that uses secrets: K-PKE encryption under
    // one public key, with one fixed message and randomness against random
    // ones. This runs the noise sampling for eta1 and eta2, the message
    // encoding and the compression of the ciphertext.
    {
      final secrets = [for (var i = 0; i < 33; i++) randomBytes(64)];
      final message = Uint8List(32);
      final randomness = Uint8List(32);
      cases.add(
        TimingCase(
          '${kem.name} encryption of a secret message',
          classA: 'one fixed message and randomness',
          classB: 'random messages and randomness',
          samples: 6000,
          prepare: (inputClass) {
            final index = 1 + random.nextInt(32);
            final secret = secrets[inputClass == 0 ? 0 : index];
            message.setRange(0, 32, secret);
            randomness.setRange(0, 32, secret, 32);
          },
          run: () {
            sink ^= KPke.encrypt(
              parameters,
              pairs[0].encapsulationKey,
              message,
              randomness,
            )[0];
          },
        ),
      );
    }

    // Encapsulation expands the public matrix by rejection sampling, so its
    // time depends on the public key. FIPS 203 specifies it that way.
    {
      final publicKey = Uint8List(kem.encapsulationKeyLength);
      cases.add(
        TimingCase(
          '${kem.name} encapsulate (public data only)',
          classA: 'one fixed public key',
          classB: 'random public keys',
          samples: 6000,
          isPublic: true,
          prepare: (inputClass) {
            final index = 1 + random.nextInt(32);
            publicKey.setAll(
              0,
              pairs[inputClass == 0 ? 0 : index].encapsulationKey,
            );
          },
          run: () {
            sink ^= kem.encapsulate(publicKey).ciphertext[0];
          },
        ),
      );
    }
  }

  // ML-KEM arithmetic: reduction and the forward transform.
  {
    final values = Int32List(4096);
    cases.add(
      TimingCase(
        'ML-KEM reduction modulo q',
        classA: 'all zero',
        classB: 'random',
        samples: 20000,
        prepare: (inputClass) {
          for (var i = 0; i < values.length; i++) {
            final value = random.nextInt(1 << 25);
            values[i] = inputClass == 0 ? 0 : value;
          }
        },
        run: () {
          var sum = 0;
          for (var round = 0; round < 8; round++) {
            for (var i = 0; i < values.length; i++) {
              sum += kemReduce(values[i]);
            }
          }
          sink ^= sum;
        },
      ),
    );

    final source = KemPolynomial(kemN);
    final work = KemPolynomial(kemN);
    cases.add(
      TimingCase(
        'ML-KEM forward NTT',
        classA: 'small coefficients',
        classB: 'uniform coefficients',
        samples: 20000,
        prepare: (inputClass) {
          for (var i = 0; i < kemN; i++) {
            final small = kemNormalize(random.nextInt(5) - 2 + kemQ);
            final uniform = random.nextInt(kemQ);
            source[i] = inputClass == 0 ? small : uniform;
          }
        },
        run: () {
          for (var round = 0; round < 16; round++) {
            work.setAll(0, source);
            kemNtt(work);
          }
          sink ^= work[0];
        },
      ),
    );
  }

  // ML-DSA arithmetic: reduction, rounding and the forward transform.
  {
    final values = Int64List(4096);
    cases.add(
      TimingCase(
        'ML-DSA reduction modulo q',
        classA: 'all zero',
        classB: 'random products',
        samples: 20000,
        prepare: (inputClass) {
          for (var i = 0; i < values.length; i++) {
            final product = random.nextInt(dsaQ) * random.nextInt(dsaQ);
            values[i] = inputClass == 0 ? 0 : product;
          }
        },
        run: () {
          var sum = 0;
          for (var round = 0; round < 8; round++) {
            for (var i = 0; i < values.length; i++) {
              sum += dsaReduce(values[i]);
            }
          }
          sink ^= sum;
        },
      ),
    );

    // The rounding functions depend on gamma2, which differs between
    // ML-DSA-44 and the other two sets, so each set is measured.
    final residues = Int32List(4096);
    for (final parameters in DsaParameters.values) {
      cases.add(
        TimingCase(
          '${parameters.name} high and low bits',
          classA: 'all zero',
          classB: 'random residues',
          samples: 20000,
          prepare: (inputClass) {
            for (var i = 0; i < residues.length; i++) {
              final residue = random.nextInt(dsaQ);
              residues[i] = inputClass == 0 ? 0 : residue;
            }
          },
          run: () {
            var sum = 0;
            for (var round = 0; round < 8; round++) {
              for (var i = 0; i < residues.length; i++) {
                sum +=
                    dsaHighBits(parameters, residues[i]) +
                    dsaLowBits(parameters, residues[i]);
                sum += dsaMagnitude(residues[i]);
              }
            }
            sink ^= sum;
          },
        ),
      );
    }

    final source = DsaPolynomial(dsaN);
    final work = DsaPolynomial(dsaN);
    cases.add(
      TimingCase(
        'ML-DSA forward NTT',
        classA: 'small coefficients',
        classB: 'uniform coefficients',
        samples: 20000,
        prepare: (inputClass) {
          for (var i = 0; i < dsaN; i++) {
            final small = dsaFromSigned(random.nextInt(5) - 2);
            final uniform = random.nextInt(dsaQ);
            source[i] = inputClass == 0 ? small : uniform;
          }
        },
        run: () {
          for (var round = 0; round < 8; round++) {
            work.setAll(0, source);
            dsaNtt(work);
          }
          sink ^= work[0];
        },
      ),
    );
  }

  // P-384, the traditional half of the hybrid key agreement.
  {
    P384Element randomElement() {
      // The top byte is cleared, which keeps the value below p.
      final element = p384FromBytes(randomBytes(48)..[0] = 0, 0);
      p384ToMontgomery(element, element);
      return element;
    }

    final elements = [for (var i = 0; i < 33; i++) randomElement()];
    final left = P384Element(p384Limbs);
    final right = P384Element(p384Limbs);
    final product = P384Element(p384Limbs);
    void prepareElements(int inputClass) {
      final a = elements[1 + random.nextInt(32)];
      final b = elements[1 + random.nextInt(32)];
      for (var i = 0; i < p384Limbs; i++) {
        left[i] = inputClass == 0 ? 0 : a[i];
        right[i] = inputClass == 0 ? 0 : b[i];
      }
    }

    cases
      ..add(
        TimingCase(
          'P-384 field multiplication and squaring',
          classA: 'all zero',
          classB: 'random elements',
          samples: 20000,
          prepare: prepareElements,
          run: () {
            for (var round = 0; round < 32; round++) {
              p384Multiply(product, left, right);
              p384Square(product, product);
              sink ^= product[0];
            }
          },
        ),
      )
      ..add(
        TimingCase(
          'P-384 field addition and subtraction',
          classA: 'all zero',
          classB: 'random elements',
          samples: 20000,
          prepare: prepareElements,
          run: () {
            for (var round = 0; round < 128; round++) {
              p384Add(product, left, right);
              p384Subtract(product, product, right);
              p384Subtract(product, right, left);
              sink ^= product[0];
            }
          },
        ),
      );

    // The scalar multiplication of ECDH: one private key against many, and
    // a private key with a single bit set against random ones. The second
    // pair would show a ladder that works less for zero bits.
    final peer = P384.publicKey(P384.generatePrivateKey());
    final keys = [for (var i = 0; i < 33; i++) P384.generatePrivateKey()];
    final sparse = Uint8List(48)..[47] = 1;
    final key = Uint8List(48);
    void runExchange() {
      sink ^= P384.sharedSecret(key, peer)[0];
    }

    cases
      ..add(
        TimingCase(
          'P-384 ECDH shared secret',
          classA: 'one fixed private key',
          classB: 'random private keys',
          samples: 1500,
          prepare: (inputClass) =>
              key.setAll(0, keys[inputClass == 0 ? 0 : 1 + random.nextInt(32)]),
          run: runExchange,
        ),
      )
      ..add(
        TimingCase(
          'P-384 ECDH shared secret, sparse key',
          classA: 'private key 1',
          classB: 'random private keys',
          samples: 1500,
          prepare: (inputClass) => key.setAll(
            0,
            inputClass == 0 ? sparse : keys[1 + random.nextInt(32)],
          ),
          run: runExchange,
        ),
      );

    // The check of a private key compares it with the group order.
    final order = Uint8List.fromList(p384Order);
    final candidate = Uint8List(48);
    cases.add(
      TimingCase(
        'P-384 private key range check',
        classA: 'differs from n in the first byte',
        classB: 'differs from n in the last byte',
        samples: 20000,
        prepare: (inputClass) {
          candidate.setAll(0, order);
          candidate[inputClass == 0 ? 0 : 47] -= 1;
        },
        run: () {
          var valid = 0;
          for (var round = 0; round < 512; round++) {
            if (P384.isValidPrivateKey(candidate)) valid++;
          }
          sink ^= valid;
        },
      ),
    );
  }

  // Comparison of byte strings. The checks of imported private keys compare
  // a value computed from the key with the one stored in it. The position
  // of the first wrong byte must not show in the running time, so the
  // classes are two rejected candidates that differ in that position. The
  // control must be flagged on the same classes.
  {
    final reference = randomBytes(64);
    final candidate = Uint8List(64);
    void prepareRejected(int inputClass) {
      candidate.setAll(0, reference);
      candidate[inputClass == 0 ? 0 : 63] ^= 1;
    }

    // The outcome of a comparison is public: the caller sees an exception
    // or a result. This case reports whether equal and unequal inputs take
    // the same time, for information.
    void prepareOutcome(int inputClass) {
      candidate.setAll(0, reference);
      candidate[0] ^= inputClass;
    }

    void compare() {
      var equal = 0;
      for (var round = 0; round < 1024; round++) {
        if (constantTimeEquals(reference, candidate)) equal++;
      }
      sink ^= equal;
    }

    cases
      ..add(
        TimingCase(
          'Constant-time comparison',
          classA: 'first byte differs',
          classB: 'last byte differs',
          samples: 20000,
          prepare: prepareRejected,
          run: compare,
        ),
      )
      ..add(
        TimingCase(
          'Constant-time comparison, outcome (public data only)',
          classA: 'equal',
          classB: 'first byte differs',
          samples: 20000,
          prepare: prepareOutcome,
          isPublic: true,
          run: compare,
        ),
      )
      ..add(
        TimingCase(
          'Control: comparison with early exit',
          classA: 'first byte differs',
          classB: 'last byte differs',
          samples: 20000,
          prepare: prepareRejected,
          isControl: true,
          run: () {
            var equal = 0;
            for (var round = 0; round < 1024; round++) {
              if (leakyEquals(reference, candidate)) equal++;
            }
            sink ^= equal;
          },
        ),
      );
  }

  // The seed of a private JSON Web Key in base64url. Each class draws from
  // 32 seeds of its own, and every measurement handles one seed 16 times.
  {
    final zeroSeeds = [for (var i = 0; i < 32; i++) Uint8List(32)];
    final randomSeeds = [for (var i = 0; i < 32; i++) randomBytes(32)];
    final zeroTexts = [for (final seed in zeroSeeds) base64UrlEncode(seed)];
    final randomTexts = [for (final seed in randomSeeds) base64UrlEncode(seed)];
    var seed = zeroSeeds.first;
    var text = zeroTexts.first;
    cases
      ..add(
        TimingCase(
          'JSON Web Key seed, base64url encoding',
          classA: 'all-zero seed',
          classB: 'random seeds',
          samples: 20000,
          prepare: (inputClass) {
            final index = random.nextInt(32);
            seed = (inputClass == 0 ? zeroSeeds : randomSeeds)[index];
          },
          run: () {
            for (var round = 0; round < 16; round++) {
              sink ^= base64UrlEncode(seed).codeUnitAt(20);
            }
          },
        ),
      )
      ..add(
        TimingCase(
          'JSON Web Key seed, base64url decoding',
          classA: 'all-zero seed',
          classB: 'random seeds',
          samples: 20000,
          prepare: (inputClass) {
            final index = random.nextInt(32);
            text = (inputClass == 0 ? zeroTexts : randomTexts)[index];
          },
          run: () {
            for (var round = 0; round < 16; round++) {
              sink ^= base64UrlDecode(text)![20];
            }
          },
        ),
      );
  }

  // The seed of an ML-KEM private key file in the Base64 of PEM. Each class
  // draws from 32 seeds of its own, and every measurement handles one seed
  // 16 times.
  {
    final zeroSeeds = [for (var i = 0; i < 32; i++) Uint8List(64)];
    final randomSeeds = [for (var i = 0; i < 32; i++) randomBytes(64)];
    final zeroTexts = [for (final seed in zeroSeeds) base64Encode(seed)];
    final randomTexts = [for (final seed in randomSeeds) base64Encode(seed)];
    var seed = zeroSeeds.first;
    var text = zeroTexts.first;
    cases
      ..add(
        TimingCase(
          'Private key file, Base64 encoding of PEM',
          classA: 'all-zero seed',
          classB: 'random seeds',
          samples: 20000,
          prepare: (inputClass) {
            final index = random.nextInt(32);
            seed = (inputClass == 0 ? zeroSeeds : randomSeeds)[index];
          },
          run: () {
            for (var round = 0; round < 16; round++) {
              sink ^= base64Encode(seed).codeUnitAt(40);
            }
          },
        ),
      )
      ..add(
        TimingCase(
          'Private key file, Base64 decoding of PEM',
          classA: 'all-zero seed',
          classB: 'random seeds',
          samples: 20000,
          prepare: (inputClass) {
            final index = random.nextInt(32);
            text = (inputClass == 0 ? zeroTexts : randomTexts)[index];
          },
          run: () {
            for (var round = 0; round < 16; round++) {
              sink ^= base64Decode(text)[40];
            }
          },
        ),
      );
  }

  return cases;
}

/// The cases of `--diagnose`: the two cases that a run has flagged so far,
/// each next to variations that narrow down where a difference comes from.
///
/// * A null case gives both classes random input. It must not be flagged,
///   or the method itself is in doubt.
/// * A fixed case compares one random input with many. If it is flagged
///   the time depends on the value in general. If only the all-zero case
///   is flagged, the difference is tied to zeros.
/// * For the ML-KEM reduction, a case runs the loop of the test without
///   the reduction, to tell the function from the loop around it.
List<TimingCase> buildDiagnosis() {
  final cases = <TimingCase>[];

  {
    final fixed = Int32List.fromList([
      for (var i = 0; i < 4096; i++) random.nextInt(1 << 25),
    ]);
    final values = Int32List(4096);
    void Function(int) fill(int Function(int inputClass, int i, int value) f) =>
        (inputClass) {
          for (var i = 0; i < values.length; i++) {
            values[i] = f(inputClass, i, random.nextInt(1 << 25));
          }
        };
    void reduceAll() {
      var sum = 0;
      for (var round = 0; round < 8; round++) {
        for (var i = 0; i < values.length; i++) {
          sum += kemReduce(values[i]);
        }
      }
      sink ^= sum;
    }

    cases
      ..add(
        TimingCase(
          'ML-KEM reduction modulo q',
          classA: 'all zero',
          classB: 'random',
          samples: 20000,
          prepare: fill((inputClass, i, value) => inputClass == 0 ? 0 : value),
          run: reduceAll,
        ),
      )
      ..add(
        TimingCase(
          'ML-KEM reduction modulo q, fixed case',
          classA: 'one fixed random input',
          classB: 'random',
          samples: 20000,
          prepare: fill(
            (inputClass, i, value) => inputClass == 0 ? fixed[i] : value,
          ),
          run: reduceAll,
        ),
      )
      ..add(
        TimingCase(
          'ML-KEM reduction modulo q, null case',
          classA: 'random',
          classB: 'random',
          samples: 20000,
          prepare: fill((inputClass, i, value) => value),
          run: reduceAll,
        ),
      )
      ..add(
        TimingCase(
          'The loop of the ML-KEM reduction case without the reduction',
          classA: 'all zero',
          classB: 'random',
          samples: 20000,
          prepare: fill((inputClass, i, value) => inputClass == 0 ? 0 : value),
          run: () {
            var sum = 0;
            for (var round = 0; round < 8; round++) {
              for (var i = 0; i < values.length; i++) {
                sum += values[i];
              }
            }
            sink ^= sum;
          },
        ),
      );
  }

  {
    P384Element randomElement() {
      // The top byte is cleared, which keeps the value below p.
      final element = p384FromBytes(randomBytes(48)..[0] = 0, 0);
      p384ToMontgomery(element, element);
      return element;
    }

    final elements = [for (var i = 0; i < 33; i++) randomElement()];
    final zero = P384Element(p384Limbs);
    final left = P384Element(p384Limbs);
    final right = P384Element(p384Limbs);
    final product = P384Element(p384Limbs);
    void Function(int) load(P384Element? classA) => (inputClass) {
      final a = elements[1 + random.nextInt(32)];
      final b = elements[1 + random.nextInt(32)];
      final useA = inputClass == 0 && classA != null;
      for (var i = 0; i < p384Limbs; i++) {
        left[i] = useA ? classA[i] : a[i];
        right[i] = useA ? classA[i] : b[i];
      }
    };
    void multiplyAndSquare() {
      for (var round = 0; round < 32; round++) {
        p384Multiply(product, left, right);
        p384Square(product, product);
        sink ^= product[0];
      }
    }

    cases
      ..add(
        TimingCase(
          'P-384 field multiplication and squaring',
          classA: 'all zero',
          classB: 'random elements',
          samples: 20000,
          prepare: load(zero),
          run: multiplyAndSquare,
        ),
      )
      ..add(
        TimingCase(
          'P-384 field multiplication and squaring, fixed case',
          classA: 'one fixed random element',
          classB: 'random elements',
          samples: 20000,
          prepare: load(elements[0]),
          run: multiplyAndSquare,
        ),
      )
      ..add(
        TimingCase(
          'P-384 field multiplication and squaring, null case',
          classA: 'random elements',
          classB: 'random elements',
          samples: 20000,
          prepare: load(null),
          run: multiplyAndSquare,
        ),
      );
  }

  return cases;
}

/// How often `--diagnose` measures each of its cases.
const int diagnosisRepetitions = 5;

String describeResult(TimingResult result) {
  final difference =
      100 * (result.meanA - result.meanB) / ((result.meanA + result.meanB) / 2);
  return 't = ${result.t.toStringAsFixed(2).padLeft(7)}   '
      'difference = ${difference.toStringAsFixed(3)}%';
}

void main(List<String> arguments) {
  stdout
    ..writeln('Statistical timing check, threshold |t| < $threshold')
    ..writeln('${Platform.operatingSystem} ${Platform.version}')
    ..writeln();

  if (arguments.contains('--diagnose')) {
    // Informational: every case is measured several times and the exit
    // code is always 0.
    final rows = <String>[];
    for (final timingCase in buildDiagnosis()) {
      stdout
        ..writeln(timingCase.name)
        ..writeln('  ${timingCase.classA} against ${timingCase.classB}');
      for (var i = 0; i < diagnosisRepetitions; i++) {
        final result = measure(timingCase);
        final verdict = result.t.abs() >= threshold ? 'flagged' : 'ok';
        stdout.writeln('  ${describeResult(result)}   $verdict');
        rows.add(summaryRow(timingCase, result, verdict, counts: false));
      }
    }
    stdout.writeln('sink: $sink');
    writeSummary(
      'Cases with an open finding',
      'For information: these cases have open findings in '
          'doc/SECURITY_REVIEW.md, and each is measured several times.',
      rows,
    );
    return;
  }

  var failed = false;
  final rows = <String>[];
  for (final timingCase in buildCases()) {
    final result = measure(timingCase);
    final flagged = result.t.abs() >= threshold;
    if (!timingCase.isPublic && flagged != timingCase.isControl) failed = true;
    final String verdict;
    if (timingCase.isControl) {
      verdict = flagged ? 'flagged, as expected' : 'NOT FLAGGED';
    } else if (timingCase.isPublic) {
      verdict = flagged ? 'varies, public data' : 'ok';
    } else {
      verdict = flagged ? 'FLAGGED' : 'ok';
    }
    stdout
      ..writeln(timingCase.name)
      ..writeln('  ${timingCase.classA} against ${timingCase.classB}')
      ..writeln('  ${describeResult(result)}   $verdict');
    rows.add(
      summaryRow(
        timingCase,
        result,
        verdict,
        counts: !timingCase.isPublic && flagged != timingCase.isControl,
      ),
    );
  }

  stdout
    ..writeln()
    ..writeln(
      'ML-DSA signing as a whole is not checked: the number of attempts of '
      'its rejection loop varies by design.',
    )
    ..writeln('sink: $sink');
  writeSummary(
    'Timing check',
    failed
        ? 'A case that counts was flagged. It is in bold. A shared runner is '
              'noisy: measure it again before trusting or dismissing it, and '
              'read it before any release.'
        : 'No case that counts was flagged.',
    rows,
  );
  exitCode = failed ? 1 : 0;
}

/// One row of the table [writeSummary] writes. [counts] puts it in bold.
String summaryRow(
  TimingCase timingCase,
  TimingResult result,
  String verdict, {
  required bool counts,
}) {
  final difference =
      100 * (result.meanA - result.meanB) / ((result.meanA + result.meanB) / 2);
  final cells = [
    timingCase.name,
    '${timingCase.classA} against ${timingCase.classB}',
    result.t.toStringAsFixed(2),
    '${difference.toStringAsFixed(3)}%',
    verdict,
  ].map((cell) => counts ? '**$cell**' : cell);
  return '| ${cells.join(' | ')} |';
}

/// Appends [rows] to the file that GITHUB_STEP_SUMMARY names, under a
/// heading with [title], the processor model and [note]. Does nothing
/// outside GitHub Actions, so a flagged case shows on the page of the run
/// and not only in the log.
void writeSummary(String title, String note, List<String> rows) {
  final path = Platform.environment['GITHUB_STEP_SUMMARY'];
  if (path == null || path.isEmpty) return;
  File(path).writeAsStringSync(
    [
      '### $title',
      '',
      'Processor: ${processorModel()}. Threshold |t| < $threshold.',
      '',
      note,
      '',
      '| Case | Classes | t | Difference | Verdict |',
      '| --- | --- | --- | --- | --- |',
      ...rows,
      '',
      '',
    ].join('\n'),
    mode: FileMode.append,
  );
}

/// The model name of the processor on Linux, or a placeholder elsewhere.
String processorModel() {
  try {
    for (final line in File('/proc/cpuinfo').readAsLinesSync()) {
      if (line.startsWith('model name')) {
        return line.substring(line.indexOf(':') + 1).trim();
      }
    }
  } on FileSystemException {
    // Not Linux.
  }
  return 'not known';
}
