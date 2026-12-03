import 'package:purepq/purepq.dart';
import 'package:test/test.dart';

void main() {
  test('exceptions print their own name and message', () {
    expect(
      const InvalidKeyException('wrong length').toString(),
      'InvalidKeyException: wrong length',
    );
    expect(
      const InvalidCiphertextException('wrong length').toString(),
      'InvalidCiphertextException: wrong length',
    );
  });

  test('exceptions share a base type', () {
    const PurePqException exception = InvalidKeyException('x');
    expect(exception.message, 'x');
    expect(const InvalidCiphertextException('y'), isA<PurePqException>());
  });
}
