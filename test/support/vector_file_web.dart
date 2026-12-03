import 'dart:js_interop';

/// The part of the browser's `XMLHttpRequest` this file needs.
@JS('XMLHttpRequest')
extension type _Request._(JSObject _) implements JSObject {
  external factory _Request();

  external void open(String method, String url, bool isAsync);

  external void send();

  external int get status;

  external String get responseText;
}

/// Reads a file below `test/vectors/`, or returns `null` when it is absent.
///
/// In a browser the test runner serves the package directory over HTTP and
/// loads each test from a page below `test/`. The file is fetched from the
/// same server with a synchronous request, so that the tests read vectors
/// the same way on every platform.
String? readVectorFile(String relativePath) {
  final page = Uri.base;
  final segments = page.pathSegments;
  final testIndex = segments.lastIndexOf('test');
  if (testIndex < 0) return null;
  final url = page.replace(
    pathSegments: [
      ...segments.take(testIndex + 1),
      'vectors',
      ...relativePath.split('/'),
    ],
    query: '',
    fragment: '',
  );
  final request = _Request()..open('GET', url.toString(), false);
  try {
    request.send();
  } on Object {
    return null;
  }
  return request.status == 200 ? request.responseText : null;
}
