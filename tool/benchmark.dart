// Timings for every public operation at every parameter set.
//
// Usage:
//
//   dart compile exe tool/benchmark.dart -o /tmp/purepq_benchmark
//   /tmp/purepq_benchmark [--json]
//
// An ahead-of-time build shows what a release build of an application gets.
// `dart run tool/benchmark.dart` works too, but measures the JIT.
//
// Every operation is timed call by call for about one second. The report
// gives the median and the 5th and 95th percentiles, because a mean hides
// the pauses of the garbage collector and the spread of ML-DSA signing,
// whose running time varies by design.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:purepq/purepq.dart';

/// The timings of one operation, in microseconds.
typedef _Timing = ({
  String name,
  double median,
  double low,
  double high,
  int samples,
});

/// Times [operation] call by call for about one second.
_Timing _measure(String name, void Function() operation) {
  for (var i = 0; i < 5; i++) {
    operation();
  }
  final samples = <int>[];
  final total = Stopwatch()..start();
  final single = Stopwatch();
  while (total.elapsedMilliseconds < 1000 || samples.length < 20) {
    single
      ..reset()
      ..start();
    operation();
    single.stop();
    samples.add(single.elapsedMicroseconds);
  }
  samples.sort();
  double percentile(int percent) =>
      samples[(samples.length - 1) * percent ~/ 100].toDouble();
  return (
    name: name,
    median: percentile(50),
    low: percentile(5),
    high: percentile(95),
    samples: samples.length,
  );
}

String _format(double microseconds) => microseconds >= 1000
    ? '${(microseconds / 1000).toStringAsFixed(2)} ms'
    : '${microseconds.toStringAsFixed(0)} us';

void main(List<String> arguments) {
  final timings = <_Timing>[];

  for (final kem in MlKem.values) {
    final keyPair = kem.generateKeyPair();
    final sent = kem.encapsulate(keyPair.encapsulationKey);
    timings
      ..add(_measure('${kem.name} key generation', kem.generateKeyPair))
      ..add(
        _measure(
          '${kem.name} encapsulate',
          () => kem.encapsulate(keyPair.encapsulationKey),
        ),
      )
      ..add(
        _measure(
          '${kem.name} decapsulate',
          () => kem.decapsulate(keyPair.decapsulationKey, sent.ciphertext),
        ),
      );
  }

  final message = Uint8List(1024);
  for (final dsa in MlDsa.values) {
    final keyPair = dsa.generateKeyPair();
    final signature = dsa.sign(keyPair.privateKey, message);
    timings
      ..add(_measure('${dsa.name} key generation', dsa.generateKeyPair))
      ..add(
        _measure(
          '${dsa.name} sign',
          () => dsa.sign(keyPair.privateKey, message),
        ),
      )
      ..add(
        _measure(
          '${dsa.name} verify',
          () => dsa.verify(keyPair.publicKey, message, signature),
        ),
      );
  }

  final clientKey = SecP384r1MlKem1024.generateClientKey();
  final response = SecP384r1MlKem1024.respond(clientKey.share);
  timings
    ..add(
      _measure(
        '${SecP384r1MlKem1024.name} client key',
        SecP384r1MlKem1024.generateClientKey,
      ),
    )
    ..add(
      _measure(
        '${SecP384r1MlKem1024.name} respond',
        () => SecP384r1MlKem1024.respond(clientKey.share),
      ),
    )
    ..add(
      _measure(
        '${SecP384r1MlKem1024.name} finish',
        () => SecP384r1MlKem1024.finish(clientKey, response.share),
      ),
    );

  if (arguments.contains('--json')) {
    stdout.writeln(
      const JsonEncoder.withIndent('  ').convert({
        'dart': Platform.version,
        'operatingSystem': Platform.operatingSystemVersion,
        'processors': Platform.numberOfProcessors,
        'unit': 'microseconds',
        'results': [
          for (final timing in timings)
            {
              'operation': timing.name,
              'median': timing.median,
              'p5': timing.low,
              'p95': timing.high,
              'samples': timing.samples,
            },
        ],
      }),
    );
    return;
  }

  stdout.writeln(
    '${'operation'.padRight(34)}${'median'.padLeft(11)}'
    '${'p5'.padLeft(11)}${'p95'.padLeft(11)}${'calls'.padLeft(8)}',
  );
  for (final timing in timings) {
    stdout.writeln(
      '${timing.name.padRight(34)}${_format(timing.median).padLeft(11)}'
      '${_format(timing.low).padLeft(11)}${_format(timing.high).padLeft(11)}'
      '${timing.samples.toString().padLeft(8)}',
    );
  }
}
