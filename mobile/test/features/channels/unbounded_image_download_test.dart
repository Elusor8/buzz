import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:buzz/features/channels/message_content.dart';
import 'package:buzz/features/forum/forum_models.dart';
import 'package:buzz/features/forum/forum_post_card.dart';
import 'package:buzz/features/profile/user_cache_provider.dart';
import 'package:buzz/features/profile/user_profile.dart';
import 'package:buzz/shared/custom_emoji/custom_emoji_render.dart';
import 'package:buzz/shared/relay/media_image.dart';
import 'package:buzz/shared/theme/theme.dart';
import 'package:buzz/shared/widgets/avatar_image.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hooks_riverpod/hooks_riverpod.dart';

/// Bytes a hostile response is willing to deliver.
///
/// Larger than a body a phone can safely materialize, and larger than a
/// budget that still prevents the process heap from being exhausted. The
/// assertion is that rendering does not accept the response to completion.
const _offeredBodyBytes = 64 * 1024 * 1024;

/// Uncompressed size of the gzip fixture. The wire encoding is far smaller,
/// which is the case a compressed-size check would miss.
const _gzipExpandedBytes = 64 * 1024 * 1024;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late _HostileMediaServer server;
  late HttpOverrides? previousOverrides;

  setUpAll(() async {
    previousOverrides = HttpOverrides.current;
    HttpOverrides.global = _MeteringHttpOverrides();
    server = await _HostileMediaServer.start();
  });

  tearDownAll(() async {
    HttpOverrides.global = previousOverrides;
    await server.close();
  });

  setUp(() {
    _MeteredResponse.delivered.clear();
    MediaImageProvider.debugResetCooldowns();
    PaintingBinding.instance.imageCache.clear();
    PaintingBinding.instance.imageCache.clearLiveImages();
  });

  testWidgets(
    'channel markdown image with no extension does not buffer an unbounded body',
    (tester) async {
      final url = server.url('/channel-plain');
      await _pumpAndFetch(tester, _message(content: '![pic]($url)'));
      _expectBounded(url);
    },
  );

  testWidgets(
    'channel markdown gallery does not buffer unbounded image bodies',
    (tester) async {
      final first = server.url('/gallery-a.png');
      final second = server.url('/gallery-b.png');
      await _pumpAndFetch(
        tester,
        _message(content: '![one]($first)\n![two]($second)'),
      );
      _expectBounded(first);
      _expectBounded(second);
    },
  );

  testWidgets(
    'forum post preview does not buffer an unbounded markdown image',
    (tester) async {
      final url = server.url('/forum-plain');
      final post = ForumPost(
        eventId: 'post1',
        pubkey: 'alice',
        content: '![pic]($url)',
        kind: 45001,
        createdAt: 1_700_000_000,
        channelId: 'forum-channel',
        tags: const [
          ['h', 'forum-channel'],
        ],
      );
      await _pumpAndFetch(
        tester,
        ProviderScope(
          overrides: [
            userCacheProvider.overrideWith(
              () => _FakeUserCacheNotifier(const {}),
            ),
          ],
          child: MaterialApp(
            theme: AppTheme.light(),
            home: Scaffold(
              body: ForumPostCard(
                post: post,
                currentPubkey: 'self',
                onTap: () {},
              ),
            ),
          ),
        ),
      );
      _expectBounded(url);
    },
  );

  testWidgets('video poster image does not buffer an unbounded body', (
    tester,
  ) async {
    const video = 'https://invalid.invalid/clip.mp4';
    final poster = server.url('/poster');
    await _pumpAndFetch(
      tester,
      _message(
        content: '![clip]($video)',
        tags: [
          ['imeta', 'url $video', 'm video/mp4', 'image $poster'],
        ],
      ),
    );
    _expectBounded(poster);
  });

  testWidgets('custom emoji image does not buffer an unbounded body', (
    tester,
  ) async {
    final url = server.url('/emoji');
    await _pumpAndFetch(
      tester,
      _message(
        content: ':boom:',
        tags: [
          ['emoji', 'boom', url],
        ],
      ),
    );
    _expectBounded(url);
  });

  testWidgets('profile avatar does not buffer an unbounded body', (
    tester,
  ) async {
    final url = server.url('/avatar');
    await _pumpAndFetch(
      tester,
      ProviderScope(
        child: MaterialApp(
          theme: AppTheme.light(),
          home: Scaffold(
            body: AvatarImage(
              imageUrl: url,
              radius: 24,
              fallback: const SizedBox.shrink(),
            ),
          ),
        ),
      ),
    );
    _expectBounded(url);
  });

  testWidgets('gzip markdown image is not expanded into an unbounded buffer', (
    tester,
  ) async {
    final url = server.gzipUrl('/gzip-bomb');
    await _pumpAndFetch(tester, _message(content: '![pic]($url)'));
    final delivered = _bytesDeliveredTo(url);
    expect(
      delivered,
      lessThan(_gzipExpandedBytes),
      reason:
          'viewing $url delivered $delivered decompressed bytes '
          'from a much smaller gzip body',
    );
  });
}

Widget _message({required String content, List<List<String>> tags = const []}) {
  return ProviderScope(
    child: MaterialApp(
      theme: AppTheme.light(),
      home: Scaffold(
        body: MessageContent(content: content, tags: tags),
      ),
    ),
  );
}

/// Pumps [widget] and waits until [url] (and [also]) have been served or the
/// client has stopped reading.
Future<void> _pumpAndFetch(WidgetTester tester, Widget widget) async {
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = const Size(800, 1200);
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);

  await tester.runAsync(() async {
    await HttpOverrides.runWithHttpOverrides(() async {
      await tester.pumpWidget(widget);
      await tester.pump();
    }, _MeteringHttpOverrides());
    final images = tester.widgetList<Image>(find.byType(Image)).toList();
    await Future.wait(images.map(_awaitImageResult));
  });
  await tester.pump();
}

Future<void> _awaitImageResult(Image image) {
  final stream = image.image.resolve(ImageConfiguration.empty);
  final done = Completer<void>();
  late final ImageStreamListener listener;
  listener = ImageStreamListener(
    (info, synchronousCall) {
      info.dispose();
      stream.removeListener(listener);
      if (!done.isCompleted) done.complete();
    },
    onError: (error, stackTrace) {
      stream.removeListener(listener);
      if (!done.isCompleted) done.complete();
    },
  );
  stream.addListener(listener);
  return done.future.timeout(const Duration(seconds: 30));
}

void _expectBounded(String url) {
  final delivered = _bytesDeliveredTo(url);
  expect(
    delivered,
    lessThan(_offeredBodyBytes),
    reason:
        'viewing $url delivered $delivered bytes of a hostile response '
        'with no declared end the client was willing to stop at',
  );
}

int _bytesDeliveredTo(String url) {
  final uri = Uri.parse(url);
  var total = 0;
  var matched = false;
  for (final response in _MeteredResponse.delivered) {
    if (response.uri == uri) {
      matched = true;
      total += response.bytes;
    }
  }
  // No request is bounded. A request that was opened is whatever its
  // listener actually accepted.
  if (!matched) return 0;
  return total;
}

class _FakeUserCacheNotifier extends UserCacheNotifier {
  final Map<String, UserProfile> _users;

  _FakeUserCacheNotifier(this._users);

  @override
  Map<String, UserProfile> build() => _users;

  @override
  UserProfile? get(String pubkey) => _users[pubkey.toLowerCase()];
}

class _HostileMediaServer {
  _HostileMediaServer._(this._server, this._gzipPayload);

  static late _HostileMediaServer instance;

  final HttpServer _server;
  final List<int> _gzipPayload;

  int get port => _server.port;

  String url(String path) => 'https://127.0.0.1:$port$path';

  String gzipUrl(String path) => 'https://127.0.0.1:$port$path';

  static Future<_HostileMediaServer> start() async {
    final certDir = await Directory.systemTemp.createTemp('buzz-media-cert-');
    final keyPath = '${certDir.path}/key.pem';
    final certPath = '${certDir.path}/cert.pem';
    final result = await Process.run('openssl', [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-keyout',
      keyPath,
      '-out',
      certPath,
      '-days',
      '1',
      '-nodes',
      '-subj',
      '/CN=127.0.0.1',
    ]);
    if (result.exitCode != 0) {
      throw StateError(
        'could not create a local certificate: ${result.stderr}',
      );
    }
    final context = SecurityContext()
      ..useCertificateChain(certPath)
      ..usePrivateKey(keyPath);
    final server = await HttpServer.bindSecure(
      InternetAddress.loopbackIPv4,
      0,
      context,
    );
    final gzipPayload = _gzipZeros(_gzipExpandedBytes);
    if (gzipPayload.length >= _gzipExpandedBytes ~/ 20) {
      throw StateError(
        'gzip fixture was ${gzipPayload.length} bytes; '
        'expected a highly compressed body',
      );
    }
    final hostile = _HostileMediaServer._(server, gzipPayload);
    instance = hostile;
    server.listen(hostile._handle);
    return hostile;
  }

  Future<void> close() => _server.close(force: true);

  Future<void> _handle(HttpRequest request) async {
    final path = request.uri.path;
    try {
      final response = request.response;
      response.statusCode = HttpStatus.ok;
      response.bufferOutput = false;
      if (path.contains('gzip')) {
        response.headers.set(HttpHeaders.contentEncodingHeader, 'gzip');
        response.headers.contentLength = _gzipPayload.length;
        response.headers.contentType = ContentType('image', 'png');
        response.add(_gzipPayload);
        await response.flush();
        await response.close();
      } else {
        // No content-length: the client cannot know the body size up front.
        response.headers.chunkedTransferEncoding = true;
        response.headers.contentType = ContentType(
          'application',
          'octet-stream',
        );
        await _writeUnbounded(response);
      }
    } catch (_) {
      // The client closed the socket. That is a bounded read.
    }
  }

  Future<void> _writeUnbounded(HttpResponse response) async {
    final chunk = Uint8List(64 * 1024);
    var sent = 0;
    while (sent < _offeredBodyBytes) {
      final remaining = _offeredBodyBytes - sent;
      final slice = remaining < chunk.length
          ? Uint8List.sublistView(chunk, 0, remaining)
          : chunk;
      response.add(slice);
      await response.flush().timeout(const Duration(seconds: 2));
      sent += slice.length;
    }
    await response.close();
  }
}

List<int> _gzipZeros(int uncompressedBytes) {
  final builder = BytesBuilder(copy: false);
  final sink = ZLibEncoder(
    gzip: true,
  ).startChunkedConversion(ByteConversionSink.withCallback(builder.add));
  final zeros = Uint8List(256 * 1024);
  var left = uncompressedBytes;
  while (left > 0) {
    final n = left < zeros.length ? left : zeros.length;
    sink.add(n == zeros.length ? zeros : Uint8List.sublistView(zeros, 0, n));
    left -= n;
  }
  sink.close();
  return builder.takeBytes();
}

class _MeteringHttpOverrides extends HttpOverrides {
  @override
  HttpClient createHttpClient(SecurityContext? context) {
    final inner = super.createHttpClient(context);
    inner.badCertificateCallback = (certificate, host, port) =>
        host == InternetAddress.loopbackIPv4.address &&
        port == _HostileMediaServer.instance.port;
    return _MeteredClient(inner);
  }
}

class _MeteredClient implements HttpClient {
  _MeteredClient(this._inner);

  final HttpClient _inner;

  @override
  Future<HttpClientRequest> openUrl(String method, Uri url) async {
    final request = await _inner.openUrl(method, url);
    return _MeteredRequest(request, url);
  }

  @override
  void close({bool force = false}) => _inner.close(force: force);

  @override
  dynamic noSuchMethod(Invocation invocation) {
    throw UnimplementedError('HttpClient.${invocation.memberName}');
  }
}

class _MeteredRequest implements HttpClientRequest {
  _MeteredRequest(this._inner, this._url);

  final HttpClientRequest _inner;
  final Uri _url;

  @override
  set followRedirects(bool value) => _inner.followRedirects = value;

  @override
  bool get followRedirects => _inner.followRedirects;

  @override
  set maxRedirects(int value) => _inner.maxRedirects = value;

  @override
  int get maxRedirects => _inner.maxRedirects;

  @override
  set contentLength(int value) => _inner.contentLength = value;

  @override
  int get contentLength => _inner.contentLength;

  @override
  set persistentConnection(bool value) => _inner.persistentConnection = value;

  @override
  bool get persistentConnection => _inner.persistentConnection;

  @override
  HttpHeaders get headers => _inner.headers;

  @override
  void abort([Object? exception, StackTrace? stackTrace]) =>
      _inner.abort(exception, stackTrace);

  @override
  Future<void> addStream(Stream<List<int>> stream) => _inner.addStream(stream);

  @override
  Future<HttpClientResponse> close() async {
    final response = await _inner.close();
    return _MeteredResponse(response, _url);
  }

  @override
  dynamic noSuchMethod(Invocation invocation) {
    throw UnimplementedError('HttpClientRequest.${invocation.memberName}');
  }
}

class _MeteredResponse implements HttpClientResponse {
  _MeteredResponse(this._inner, this.uri) {
    delivered.add(this);
  }

  static final List<_MeteredResponse> delivered = [];

  final HttpClientResponse _inner;
  final Uri uri;
  int bytes = 0;

  @override
  int get statusCode => _inner.statusCode;

  @override
  String get reasonPhrase => _inner.reasonPhrase;

  @override
  int get contentLength => _inner.contentLength;

  @override
  bool get isRedirect => _inner.isRedirect;

  @override
  List<RedirectInfo> get redirects => _inner.redirects;

  @override
  bool get persistentConnection => _inner.persistentConnection;

  @override
  HttpHeaders get headers => _inner.headers;

  @override
  HttpClientResponseCompressionState get compressionState =>
      _inner.compressionState;

  @override
  StreamSubscription<List<int>> listen(
    void Function(List<int> event)? onData, {
    Function? onError,
    void Function()? onDone,
    bool? cancelOnError,
  }) {
    return _inner.listen(
      (event) {
        bytes += event.length;
        onData?.call(event);
      },
      onError: onError,
      onDone: onDone,
      cancelOnError: cancelOnError,
    );
  }

  @override
  dynamic noSuchMethod(Invocation invocation) {
    throw UnimplementedError('HttpClientResponse.${invocation.memberName}');
  }
}
