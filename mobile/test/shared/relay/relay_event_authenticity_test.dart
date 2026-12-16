import 'dart:convert';

import 'package:buzz/features/channels/channel_window.dart';
import 'package:buzz/features/channels/timeline_message.dart';
import 'package:buzz/features/forum/forum_models.dart';
import 'package:buzz/features/search/search_provider.dart';
import 'package:buzz/shared/auth/auth_provider.dart';
import 'package:buzz/shared/relay/relay.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hooks_riverpod/hooks_riverpod.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart' as http_testing;
import 'package:nostr/nostr.dart' as nostr;

const _channelId = '11111111-1111-4111-8111-111111111111';

/// Relay frames a community member did not sign must not be rendered as that
/// member's channel, forum, or search messages.
void main() {
  test('channel history keeps a signed message and drops forgeries', () async {
    final victim = _MemberKeys();
    final authentic = victim.sign(
      kind: EventKind.streamMessageV2,
      content: 'signed channel message',
      createdAt: 1_700_000_100,
      tags: [
        ['h', _channelId],
      ],
    );
    final session = RelaySessionNotifier();
    final shown = await _historyTimeline(session, [authentic]);

    expect(_attributedTo(shown, victim, 'signed channel message'), isTrue);

    final forged = _forgeries(victim);
    final impersonated = await _historyTimeline(session, [
      forged.badSignature,
      forged.swappedBody,
      forged.emptySignature,
      forged.missingSignature,
    ]);

    expect(_showsForgery(impersonated, victim, forged), isFalse);
  });

  test(
    'live channel events keep a signed message and drop forgeries',
    () async {
      final victim = _MemberKeys();
      final authentic = victim.sign(
        kind: EventKind.streamMessage,
        content: 'signed live message',
        createdAt: 1_700_000_110,
        tags: [
          ['h', _channelId],
        ],
      );
      final session = RelaySessionNotifier();
      final shown = await _liveTimeline(session, [authentic]);

      expect(_attributedTo(shown, victim, 'signed live message'), isTrue);

      final forged = _forgeries(victim);
      final impersonated = await _liveTimeline(session, [
        forged.badSignature,
        forged.swappedBody,
        forged.emptySignature,
      ]);

      expect(_showsForgery(impersonated, victim, forged), isFalse);
    },
  );

  test(
    'channel window query keeps a signed message and drops forgeries',
    () async {
      final victim = _MemberKeys();
      final viewer = nostr.Keys.generate();
      final authentic = victim.sign(
        kind: EventKind.streamMessageV2,
        content: 'signed window message',
        createdAt: 1_700_000_120,
        tags: [
          ['h', _channelId],
        ],
      );
      final responses = <String>[];
      final session = RelaySessionNotifier(
        httpClient: http_testing.MockClient((request) async {
          return http.Response(responses.removeAt(0), 200);
        }),
      );
      final container = _mount(session, viewer);
      addTearDown(container.dispose);

      responses.add(jsonEncode([_boundsEvent(), authentic]));
      final shown = _windowTimeline(
        await container.read(relaySessionProvider.notifier).queryRelay([
          _windowFilter(),
        ]),
      );
      expect(_attributedTo(shown, victim, 'signed window message'), isTrue);

      final forged = _forgeries(victim);
      responses.add(
        jsonEncode([
          _boundsEvent(),
          forged.badSignature,
          forged.swappedBody,
          forged.emptySignature,
        ]),
      );
      List<NostrEvent> delivered = const [];
      try {
        delivered = await container
            .read(relaySessionProvider.notifier)
            .queryRelay([_windowFilter()]);
      } catch (_) {
        delivered = const [];
      }

      expect(
        _showsForgery(_windowTimeline(delivered), victim, forged),
        isFalse,
      );
    },
  );

  test('forum posts keep a signed post and drop forgeries', () async {
    final victim = _MemberKeys();
    final root = victim.sign(
      kind: EventKind.forumPost,
      content: 'signed forum post',
      createdAt: 1_700_000_130,
      tags: [
        ['h', _channelId],
      ],
    );
    final session = RelaySessionNotifier();
    final posts = ForumPostsResponse.fromEvents(
      await _collectHistory(session, NostrFilters.forumPosts(_channelId), [
        root,
      ]),
    );

    expect(
      posts.posts.any(
        (post) =>
            post.pubkey.toLowerCase() == victim.pubkey &&
            post.content == 'signed forum post',
      ),
      isTrue,
    );

    final forged = _forgeries(victim, kind: EventKind.forumPost);
    final impersonatedPosts = ForumPostsResponse.fromEvents(
      await _collectHistory(session, NostrFilters.forumPosts(_channelId), [
        forged.badSignature,
        forged.swappedBody,
        forged.emptySignature,
      ]),
    );

    expect(
      impersonatedPosts.posts.any(
        (post) =>
            post.pubkey.toLowerCase() == victim.pubkey &&
            forged.contents.contains(post.content),
      ),
      isFalse,
    );
  });

  test(
    'forum thread keeps a signed root and reply and drops forgeries',
    () async {
      final victim = _MemberKeys();
      final root = victim.sign(
        kind: EventKind.forumPost,
        content: 'signed forum post',
        createdAt: 1_700_000_130,
        tags: [
          ['h', _channelId],
        ],
      );
      final replyTags = [
        ['h', _channelId],
        ['e', root['id'] as String, '', 'root'],
        ['e', root['id'] as String, '', 'reply'],
      ];
      final reply = victim.sign(
        kind: EventKind.forumComment,
        content: 'signed forum reply',
        createdAt: 1_700_000_131,
        tags: replyTags,
      );
      final session = RelaySessionNotifier();
      final thread = await _thread(
        session,
        root['id'] as String,
        [root],
        [reply],
      );

      expect(thread.post.content, 'signed forum post');
      expect(thread.post.pubkey.toLowerCase(), victim.pubkey);
      expect(
        thread.replies.any(
          (entry) =>
              entry.pubkey.toLowerCase() == victim.pubkey &&
              entry.content == 'signed forum reply',
        ),
        isTrue,
      );

      final forgedRoot = _forgeries(victim, kind: EventKind.forumPost);
      final forgedReply = _forgeries(
        victim,
        kind: EventKind.forumComment,
        tags: replyTags,
      );
      final impersonatedThread = await _thread(
        session,
        root['id'] as String,
        [forgedRoot.badSignature, root],
        [forgedReply.swappedBody, forgedReply.emptySignature, reply],
      );

      final shown = [
        impersonatedThread.post.content,
        for (final entry in impersonatedThread.replies) entry.content,
      ];
      expect(
        shown.any(
          (content) =>
              forgedRoot.contents.contains(content) ||
              forgedReply.contents.contains(content),
        ),
        isFalse,
      );
      expect(impersonatedThread.post.pubkey.toLowerCase(), victim.pubkey);
      expect(shown, containsAll(['signed forum post', 'signed forum reply']));
    },
  );

  test('search hits keep a signed message and drop forgeries', () async {
    final victim = _MemberKeys();
    final authentic = victim.sign(
      kind: EventKind.streamMessageV2,
      content: 'signed search message',
      createdAt: 1_700_000_140,
      tags: [
        ['h', _channelId],
      ],
    );
    final session = RelaySessionNotifier();
    final filter = NostrFilter(
      kinds: const [9, 40002, 45001, 45003],
      search: 'signed',
      tags: {
        '#h': [_channelId],
      },
      limit: 20,
    );
    final hits = _searchHits(
      await _collectHistory(session, filter, [authentic]),
    );

    expect(
      hits.any(
        (hit) =>
            hit.pubkey.toLowerCase() == victim.pubkey &&
            hit.content == 'signed search message',
      ),
      isTrue,
    );

    final forged = _forgeries(victim);
    final impersonated = _searchHits(
      await _collectHistory(session, filter, [
        forged.badSignature,
        forged.swappedBody,
        forged.emptySignature,
      ]),
    );

    expect(
      impersonated.any((hit) => forged.contents.contains(hit.content)),
      isFalse,
    );
  });
}

class _MemberKeys {
  _MemberKeys() : keys = nostr.Keys.generate() {
    secretKey = nostr.Nip19.decode(payload: keys.nsec).data;
  }

  final nostr.Keys keys;
  late final String secretKey;

  String get pubkey => keys.public.toLowerCase();

  Map<String, dynamic> sign({
    required int kind,
    required String content,
    required int createdAt,
    required List<List<String>> tags,
  }) {
    final event = nostr.Event.from(
      kind: kind,
      content: content,
      tags: tags,
      secretKey: secretKey,
      createdAt: createdAt,
      verify: true,
    );
    return event.toMap();
  }
}

class _Forgeries {
  _Forgeries({
    required this.badSignature,
    required this.swappedBody,
    required this.emptySignature,
    required this.missingSignature,
  });

  final Map<String, dynamic> badSignature;
  final Map<String, dynamic> swappedBody;
  final Map<String, dynamic> emptySignature;
  final Map<String, dynamic> missingSignature;

  List<String> get contents => [
    badSignature['content'] as String,
    swappedBody['content'] as String,
    emptySignature['content'] as String,
    missingSignature['content'] as String,
  ];
}

_Forgeries _forgeries(
  _MemberKeys victim, {
  int kind = EventKind.streamMessageV2,
  List<List<String>>? tags,
}) {
  tags ??= [
    ['h', _channelId],
  ];
  final swappedSource = victim.sign(
    kind: kind,
    content: 'body before it was replaced',
    createdAt: 1_700_000_200,
    tags: tags,
  );
  final swappedBody = {...swappedSource, 'content': 'forged swapped body'};
  expect(
    () => nostr.Event.fromMap(swappedBody, verify: true),
    throwsA(isA<nostr.EventValidationException>()),
  );

  final badSource = victim.sign(
    kind: kind,
    content: 'forged bad signature',
    createdAt: 1_700_000_300,
    tags: tags,
  );
  final badSignature = {...badSource, 'sig': '00' * 64};
  expect(
    () => nostr.Event.fromMap(badSignature, verify: true),
    throwsA(isA<nostr.EventValidationException>()),
  );

  final emptySource = victim.sign(
    kind: kind,
    content: 'forged empty signature',
    createdAt: 1_700_000_150,
    tags: tags,
  );
  final emptySignature = {...emptySource, 'sig': ''};

  final missingSource = victim.sign(
    kind: kind,
    content: 'forged missing signature',
    createdAt: 1_700_000_140,
    tags: tags,
  );
  final missingSignature = {...missingSource}..remove('sig');

  return _Forgeries(
    badSignature: badSignature,
    swappedBody: swappedBody,
    emptySignature: emptySignature,
    missingSignature: missingSignature,
  );
}

class _ShownMessage {
  const _ShownMessage(this.pubkey, this.content);

  final String pubkey;
  final String content;
}

bool _attributedTo(
  List<_ShownMessage> shown,
  _MemberKeys victim,
  String content,
) {
  return shown.any(
    (message) =>
        message.pubkey.toLowerCase() == victim.pubkey &&
        message.content == content,
  );
}

bool _showsForgery(
  List<_ShownMessage> shown,
  _MemberKeys victim,
  _Forgeries forged,
) {
  return shown.any(
    (message) =>
        message.pubkey.toLowerCase() == victim.pubkey &&
        forged.contents.contains(message.content),
  );
}

List<_ShownMessage> _timelineOf(List<NostrEvent> events) {
  final ordered = [...events]
    ..sort((a, b) => a.createdAt.compareTo(b.createdAt));
  return [
    for (final message in formatTimeline(ordered))
      _ShownMessage(message.pubkey, message.content),
  ];
}

Future<List<_ShownMessage>> _historyTimeline(
  RelaySessionNotifier session,
  List<Map<String, dynamic>> frames,
) async {
  return _timelineOf(
    await _collectHistory(session, NostrFilters.messages(_channelId), frames),
  );
}

Future<List<NostrEvent>> _collectHistory(
  RelaySessionNotifier session,
  NostrFilter filter,
  List<Map<String, dynamic>> frames,
) async {
  final socket = _CaptureSocket();
  session.debugAttachSocketForTest(socket);
  final pending = session.fetchHistory(filter);
  final subId = _latestSubId(socket);
  for (final frame in frames) {
    _deliver(session, ['EVENT', subId, frame]);
  }
  _deliver(session, ['EOSE', subId]);
  return pending;
}

Future<List<_ShownMessage>> _liveTimeline(
  RelaySessionNotifier session,
  List<Map<String, dynamic>> frames,
) async {
  final socket = _CaptureSocket();
  session.debugAttachSocketForTest(socket);
  final received = <NostrEvent>[];
  final pending = session.subscribe(
    NostrFilters.messages(_channelId),
    received.add,
  );
  final subId = _latestSubId(socket);
  _deliver(session, ['EOSE', subId]);
  final unsubscribe = await pending;
  for (final frame in frames) {
    _deliver(session, ['EVENT', subId, frame]);
  }
  session.debugFlushEventBuffer();
  unsubscribe();
  return _timelineOf(received);
}

Future<ForumThreadResponse> _thread(
  RelaySessionNotifier session,
  String rootId,
  List<Map<String, dynamic>> rootFrames,
  List<Map<String, dynamic>> replyFrames,
) async {
  final socket = _CaptureSocket();
  session.debugAttachSocketForTest(socket);
  final rootsPending = session.fetchHistory(
    NostrFilter(kinds: const [9, 40002, 45001, 45003], ids: [rootId], limit: 1),
  );
  final rootSubId = _latestSubId(socket);
  final repliesPending = session.fetchHistory(
    NostrFilters.forumThread(rootId, _channelId),
  );
  final replySubId = _latestSubId(socket);
  for (final frame in rootFrames) {
    _deliver(session, ['EVENT', rootSubId, frame]);
  }
  for (final frame in replyFrames) {
    _deliver(session, ['EVENT', replySubId, frame]);
  }
  _deliver(session, ['EOSE', rootSubId]);
  _deliver(session, ['EOSE', replySubId]);
  final roots = await rootsPending;
  final replies = await repliesPending;
  expect(roots, isNotEmpty);
  return ForumThreadResponse.fromEvents(root: roots.first, replies: replies);
}

List<_ShownMessage> _windowTimeline(List<NostrEvent> events) {
  try {
    final page = parseChannelWindowResponse(events, _channelId, null);
    final store = replaceNewestChannelWindow(
      const ChannelWindowStore.empty(),
      page,
    );
    return _timelineOf(flattenChannelWindowEvents(store));
  } catch (_) {
    return const [];
  }
}

List<SearchHit> _searchHits(List<NostrEvent> events) {
  return [
    for (final event in events)
      SearchHit(
        eventId: event.id,
        content: event.content,
        kind: event.kind,
        pubkey: event.pubkey,
        channelId: event.channelId,
        channelName: null,
        createdAt: event.createdAt,
        score: 0,
        tags: event.tags,
      ),
  ];
}

NostrFilter _windowFilter() => NostrFilter(
  kinds: EventKind.channelTimelineContentKinds,
  tags: {
    '#h': [_channelId],
  },
  limit: 50,
  extensions: const {
    'top_level': true,
    'include_summaries': true,
    'include_aux': true,
  },
);

Map<String, dynamic> _boundsEvent() {
  final relay = _MemberKeys();
  return relay.sign(
    kind: EventKind.channelWindowBounds,
    content: '{"has_more":false,"next_cursor":null}',
    createdAt: 1_700_000_050,
    tags: [
      ['d', '$_channelId:head'],
    ],
  );
}

ProviderContainer _mount(RelaySessionNotifier session, nostr.Keys viewer) {
  return ProviderContainer(
    overrides: [
      relaySessionProvider.overrideWith(() => session),
      relayConfigProvider.overrideWith(
        () => _FakeRelayConfigNotifier(
          baseUrl: 'https://relay.example',
          nsec: viewer.nsec,
        ),
      ),
      authProvider.overrideWith(_IdleAuthNotifier.new),
    ],
  );
}

void _deliver(RelaySessionNotifier session, Object frame) {
  final decoded = jsonDecode(jsonEncode(frame)) as List<dynamic>;
  try {
    session.debugHandleMessage(decoded);
  } catch (_) {
    // Rejection may surface as an exception. The event still must not render.
  }
}

String _latestSubId(_CaptureSocket socket) {
  final requests = socket.sent.where(
    (message) => message.isNotEmpty && message.first == 'REQ',
  );
  return requests.last[1] as String;
}

class _CaptureSocket extends RelaySocket {
  _CaptureSocket()
    : super(
        wsUrl: 'wss://relay.example',
        nsec: null,
        onMessage: (_) {},
        onConnected: () {},
        onDisconnected: (_) {},
      );

  final List<List<dynamic>> sent = [];

  @override
  void send(List<dynamic> payload) => sent.add(payload);

  @override
  Future<void> connect() async {}

  @override
  void dispose() {}
}

class _FakeRelayConfigNotifier extends RelayConfigNotifier {
  _FakeRelayConfigNotifier({required String baseUrl, required String? nsec})
    : _baseUrl = baseUrl,
      _nsec = nsec;

  final String _baseUrl;
  final String? _nsec;

  @override
  RelayConfig build() => RelayConfig(baseUrl: _baseUrl, nsec: _nsec);
}

class _IdleAuthNotifier extends AuthNotifier {
  @override
  Future<AuthState> build() async =>
      const AuthState(status: AuthStatus.unauthenticated);
}
