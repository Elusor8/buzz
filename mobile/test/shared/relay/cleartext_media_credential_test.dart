// ignore_for_file: depend_on_referenced_packages

import 'dart:async';
import 'dart:convert';

import 'package:buzz/features/channels/media_viewer_page.dart';
import 'package:buzz/features/channels/message_content.dart';
import 'package:buzz/shared/custom_emoji/custom_emoji.dart';
import 'package:buzz/shared/custom_emoji/custom_emoji_provider.dart';
import 'package:buzz/shared/emoji/emoji_data_provider.dart';
import 'package:buzz/shared/relay/relay.dart';
import 'package:buzz/shared/theme/theme.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hooks_riverpod/hooks_riverpod.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart' as http_testing;
import 'package:nostr/nostr.dart' as nostr;
import 'package:url_launcher_platform_interface/link.dart';
import 'package:url_launcher_platform_interface/url_launcher_platform_interface.dart';
import 'package:video_player_platform_interface/video_player_platform_interface.dart';

/// 1x1 PNG so an image fetch that does happen can finish decoding.
final _pngBytes = base64Decode(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAA'
  'AAYAAjCB0C8AAAAASUVORK5CYII=',
);

const _blobA =
    'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const _blobB =
    'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

/// Records cleartext media reads. A read credential on any non-https target
/// is the disclosure, whether the bytes came from the HTTP client or were
/// handed to the video player.
class _Capture {
  final requests = <http.Request>[];
  final videoUris = <Uri>[];
  final videoHeaders = <Map<String, String>>[];

  late final http.Client client = http_testing.MockClient.streaming((
    request,
    bodyStream,
  ) async {
    requests.add(
      http.Request(request.method, request.url)
        ..headers.addAll(request.headers),
    );
    try {
      await bodyStream.drain<void>();
    } catch (_) {
      // An aborted media download still transmitted its headers.
    }
    return http.StreamedResponse(
      Stream<List<int>>.value(_pngBytes),
      200,
      headers: const {'content-type': 'image/png'},
    );
  });

  void expectNoCleartextCredential() {
    for (final request in requests) {
      final leaked =
          request.url.scheme != 'https' && _hasReadCredential(request.headers);
      expect(
        leaked,
        isFalse,
        reason:
            'A media read credential was sent on ${request.url.scheme} '
            'to ${request.url.host}${request.url.path}',
      );
    }
    for (var i = 0; i < videoUris.length; i++) {
      final uri = videoUris[i];
      final leaked =
          uri.scheme != 'https' && _hasReadCredential(videoHeaders[i]);
      expect(
        leaked,
        isFalse,
        reason:
            'A media read credential was given to the video player for '
            '${uri.scheme}://${uri.host}${uri.path}',
      );
    }
  }
}

bool _hasReadCredential(Map<String, String> headers) {
  return headers.keys.any((key) => key.toLowerCase() == 'authorization');
}

class _FixedRelayConfig extends RelayConfigNotifier {
  _FixedRelayConfig(this.baseUrl, this.nsec);

  final String baseUrl;
  final String nsec;

  @override
  RelayConfig build() => RelayConfig(baseUrl: this.baseUrl, nsec: nsec);
}

class _RecordingVideoPlatform extends VideoPlayerPlatform {
  _RecordingVideoPlatform(this.capture);

  final _Capture capture;

  @override
  Future<void> init() async {}

  @override
  Future<void> dispose(int playerId) async {}

  @override
  Future<int?> createWithOptions(VideoCreationOptions options) async {
    final uri = Uri.tryParse(options.dataSource.uri ?? '');
    if (uri != null) {
      capture.videoUris.add(uri);
      capture.videoHeaders.add(
        Map<String, String>.from(options.dataSource.httpHeaders),
      );
    }
    return capture.videoUris.length;
  }

  @override
  Stream<VideoEvent> videoEventsFor(int playerId) {
    return Stream<VideoEvent>.value(
      VideoEvent(
        eventType: VideoEventType.initialized,
        duration: const Duration(seconds: 1),
        size: const Size(16, 9),
      ),
    );
  }

  @override
  Future<void> setLooping(int playerId, bool looping) async {}

  @override
  Future<void> play(int playerId) async {}

  @override
  Future<void> pause(int playerId) async {}

  @override
  Future<void> setVolume(int playerId, double volume) async {}

  @override
  Future<void> seekTo(int playerId, Duration position) async {}

  @override
  Future<void> setPlaybackSpeed(int playerId, double speed) async {}

  @override
  Future<Duration> getPosition(int playerId) async => Duration.zero;

  @override
  Future<void> setMixWithOthers(bool mixWithOthers) async {}

  @override
  Widget buildView(int playerId) => const SizedBox.shrink();

  @override
  Widget buildViewWithOptions(VideoViewOptions options) =>
      const SizedBox.shrink();
}

class _SilentUrlLauncher extends UrlLauncherPlatform {
  @override
  LinkDelegate? get linkDelegate => null;

  @override
  Future<bool> launchUrl(String url, LaunchOptions options) async => true;
}

class _MessageHost extends StatefulWidget {
  const _MessageHost({required this.initialContent, this.maxLines, this.tags});

  final String initialContent;
  final int? maxLines;
  final List<List<String>>? tags;

  @override
  State<_MessageHost> createState() => _MessageHostState();
}

class _MessageHostState extends State<_MessageHost> {
  late String _content = widget.initialContent;

  void show(String content) => setState(() => _content = content);

  @override
  Widget build(BuildContext context) {
    return MessageContent(
      content: _content,
      maxLines: widget.maxLines,
      tags: widget.tags ?? const [],
    );
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late String nsec;
  late _Capture capture;

  setUp(() {
    nsec = nostr.Keys.generate().nsec;
    capture = _Capture();
    MediaImageProvider.debugResetCooldowns();
    MediaImageProvider.debugNow = DateTime.now;
    PaintingBinding.instance.imageCache.clear();
    PaintingBinding.instance.imageCache.clearLiveImages();

    final previousVideo = VideoPlayerPlatform.instance;
    final previousLauncher = UrlLauncherPlatform.instance;
    VideoPlayerPlatform.instance = _RecordingVideoPlatform(capture);
    UrlLauncherPlatform.instance = _SilentUrlLauncher();
    addTearDown(() {
      VideoPlayerPlatform.instance = previousVideo;
      UrlLauncherPlatform.instance = previousLauncher;
    });
  });

  group('MediaGetAuthService', () {
    test('does not mint a read credential for a cleartext relay media URL', () {
      final service = MediaGetAuthService(
        baseUrl: 'https://relay.example',
        nsec: nsec,
      );
      final httpsHeaders = service.headersFor(
        'https://relay.example/media/$_blobA.jpg',
      );
      final cleartextHeaders = service.headersFor(
        'http://relay.example/media/$_blobB.jpg',
      );

      expect(
        _hasReadCredential(cleartextHeaders),
        isFalse,
        reason: 'cleartext media URL received a read credential',
      );
      expect(
        identical(cleartextHeaders, httpsHeaders) &&
            _hasReadCredential(cleartextHeaders),
        isFalse,
        reason: 'cached https read credential was reused for a cleartext URL',
      );
    });

    test('does not mint a credential when default ports hide the scheme', () {
      final service = MediaGetAuthService(
        baseUrl: 'https://Relay.Example:443',
        nsec: nsec,
      );

      expect(
        _hasReadCredential(
          service.headersFor('http://relay.example/media/$_blobA.jpg'),
        ),
        isFalse,
      );
      expect(
        _hasReadCredential(
          service.headersFor('http://relay.example:80/media/$_blobA.jpg'),
        ),
        isFalse,
      );
      expect(
        _hasReadCredential(
          service.headersFor('http://relay.example:443/media/$_blobA.jpg'),
        ),
        isFalse,
      );
    });

    test('does not mint a credential for cleartext on a non-default port', () {
      final service = MediaGetAuthService(
        baseUrl: 'https://relay.example:8443',
        nsec: nsec,
      );
      service.headersFor('https://relay.example:8443/media/$_blobA.jpg');

      expect(
        _hasReadCredential(
          service.headersFor('http://relay.example:8443/media/$_blobB.jpg'),
        ),
        isFalse,
      );
    });
  });

  group('MediaImageProvider', () {
    test(
      'does not send a cached read credential on a cleartext fetch',
      () async {
        final auth = MediaGetAuthService(
          baseUrl: 'wss://relay.example',
          nsec: nsec,
        );

        Future<void> resolve(String url) {
          final provider = MediaImageProvider(
            url: url,
            auth: auth,
            client: capture.client,
          );
          return _awaitImage(provider.resolve(const ImageConfiguration()));
        }

        await resolve('https://relay.example/media/$_blobA.jpg');
        await resolve('http://relay.example/media/$_blobB.jpg');
        await resolve('http://relay.example:443/media/$_blobB.png');

        expect(capture.requests, isNotEmpty);
        capture.expectNoCleartextCredential();
      },
    );
  });

  group('message rendering', () {
    testWidgets(
      'channel image markdown does not fetch cleartext with a read credential',
      (tester) async {
        const cleartext = 'http://relay.example/media/$_blobB.jpg';
        await _pumpMessage(
          tester,
          capture: capture,
          nsec: nsec,
          baseUrl: 'wss://relay.example',
          content: '![pic](https://relay.example/media/$_blobA.jpg)',
        );
        tester
            .state<_MessageHostState>(find.byType(_MessageHost))
            .show('![pic]($cleartext)');
        await _flush(tester);

        expect(
          find.byKey(const ValueKey('message-media-image-preview:$cleartext')),
          findsOneWidget,
        );
        capture.expectNoCleartextCredential();
      },
    );

    testWidgets(
      'activity preview loads a cleartext image without a read credential',
      (tester) async {
        const cleartext = 'http://relay.example/media/$_blobA.jpg';
        await _pumpMessage(
          tester,
          capture: capture,
          nsec: nsec,
          baseUrl: 'https://relay.example',
          maxLines: 2,
          content: 'mentioned you\n\n![pic]($cleartext)',
        );

        expect(
          find.byKey(const ValueKey('message-media-image-preview:$cleartext')),
          findsOneWidget,
        );
        capture.expectNoCleartextCredential();
      },
    );

    testWidgets(
      'a cleartext image gallery does not fetch with a read credential',
      (tester) async {
        const first = 'http://relay.example/media/$_blobA.jpg';
        const second = 'http://relay.example:80/media/$_blobB.png';
        await _pumpMessage(
          tester,
          capture: capture,
          nsec: nsec,
          baseUrl: 'https://Relay.Example:443',
          content: '![one]($first)\n![two]($second)',
        );

        expect(
          find.byKey(const ValueKey('message-media-carousel-count')),
          findsOneWidget,
        );
        capture.expectNoCleartextCredential();
      },
    );

    testWidgets(
      'opening a cleartext relay link does not send a read credential',
      (tester) async {
        const cleartext = 'http://relay.example/media/$_blobA.pdf';
        await _pumpMessage(
          tester,
          capture: capture,
          nsec: nsec,
          baseUrl: 'https://relay.example',
          content: '[notes.pdf]($cleartext)',
        );

        await tester.tap(find.text('notes.pdf'));
        await _flush(tester);

        capture.expectNoCleartextCredential();
      },
    );

    testWidgets(
      'a cleartext video preview does not receive a read credential',
      (tester) async {
        const cleartext = 'http://relay.example:8443/media/$_blobA.mp4';
        await _pumpMessage(
          tester,
          capture: capture,
          nsec: nsec,
          baseUrl: 'https://relay.example:8443',
          content: '![clip]($cleartext)',
        );

        expect(
          find.byKey(const ValueKey('message-media-video-preview:$cleartext')),
          findsOneWidget,
        );
        capture.expectNoCleartextCredential();
      },
    );

    testWidgets(
      'the video viewer does not download cleartext media with a read credential',
      (tester) async {
        const cleartext = 'http://relay.example/media/$_blobB.mp4';
        await tester.pumpWidget(
          ProviderScope(
            overrides: [
              relayConfigProvider.overrideWith(
                () => _FixedRelayConfig('https://relay.example', nsec),
              ),
              mediaHttpClientProvider.overrideWithValue(capture.client),
              customEmojiListProvider.overrideWithValue(const <CustomEmoji>[]),
              nativeEmojiGlyphsProvider.overrideWithValue(<String>{}),
            ],
            child: const MaterialApp(
              home: MediaVideoViewerPage(videoUrl: cleartext),
            ),
          ),
        );
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 200));

        expect(
          find.byKey(const ValueKey('message-media-video-viewer')),
          findsOneWidget,
        );
        capture.expectNoCleartextCredential();
      },
    );
  });
}

Future<void> _pumpMessage(
  WidgetTester tester, {
  required _Capture capture,
  required String nsec,
  required String baseUrl,
  required String content,
  int? maxLines,
  List<List<String>>? tags,
}) async {
  await tester.pumpWidget(
    ProviderScope(
      overrides: [
        relayConfigProvider.overrideWith(
          () => _FixedRelayConfig(baseUrl, nsec),
        ),
        mediaHttpClientProvider.overrideWithValue(capture.client),
        customEmojiListProvider.overrideWithValue(const <CustomEmoji>[]),
        nativeEmojiGlyphsProvider.overrideWithValue(<String>{}),
      ],
      child: MaterialApp(
        theme: AppTheme.light(),
        home: Scaffold(
          body: _MessageHost(
            initialContent: content,
            maxLines: maxLines,
            tags: tags,
          ),
        ),
      ),
    ),
  );
  await _flush(tester);
}

Future<void> _flush(WidgetTester tester) async {
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 100));
  await tester.pump();
}

Future<void> _awaitImage(ImageStream stream) {
  final done = Completer<void>();
  late final ImageStreamListener listener;
  listener = ImageStreamListener(
    (image, synchronousCall) {
      image.dispose();
      stream.removeListener(listener);
      if (!done.isCompleted) done.complete();
    },
    onError: (exception, stackTrace) {
      stream.removeListener(listener);
      if (!done.isCompleted) done.complete();
    },
  );
  stream.addListener(listener);
  return done.future.timeout(const Duration(seconds: 5));
}
