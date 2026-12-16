import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:buzz/features/channels/channel_management_provider.dart';
import 'package:buzz/features/channels/channels_provider.dart';
import 'package:buzz/features/channels/dm_channel_labels.dart';
import 'package:buzz/features/channels/mentions/mention_candidates.dart';
import 'package:buzz/features/channels/mentions/mention_candidates_provider.dart';
import 'package:buzz/features/profile/user_cache_provider.dart';
import 'package:buzz/features/profile/user_profile.dart';
import 'package:buzz/features/profile/user_profile_sheet.dart';
import 'package:buzz/features/pulse/note_card.dart';
import 'package:buzz/features/pulse/pulse_models.dart';
import 'package:buzz/shared/auth/auth_provider.dart';
import 'package:buzz/shared/community/community_provider.dart';
import 'package:buzz/shared/relay/relay.dart';
import 'package:buzz/shared/theme/theme.dart';
import 'package:buzz/shared/theme/theme_provider.dart';
import 'package:buzz/shared/widgets/message_author_meta.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hooks_riverpod/hooks_riverpod.dart';
import 'package:nostr/nostr.dart' as nostr;
import 'package:shared_preferences/shared_preferences.dart';

/// Security property: a NIP-05 string from a member's kind 0 profile is an
/// identity handle only when this community's well-known document assigns that
/// handle to that pubkey. The relay keeps the raw event (including a handle it
/// refused to bind) and answers `GET /.well-known/nostr.json?name=` from the
/// users table. These tests drive the mobile client against that pair of
/// responses and require every identity surface to follow the document.
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late _CommunityRelay relay;
  late nostr.Keys viewer;
  late nostr.Keys takenHandleAttacker;
  late nostr.Keys offDomainAttacker;
  late nostr.Keys bareHandleAttacker;
  late nostr.Keys verifiedMember;
  late SharedPreferences prefs;

  const takenHandle = 'alice@127.0.0.1';
  const offDomainHandle = 'ceo@executive.example';
  const verifiedHandle = 'sam@127.0.0.1';
  const takenDisplayName = 'Pat Taken';
  const offDomainDisplayName = 'Pat Offdomain';

  setUp(() {
    HttpOverrides.global = null;
  });

  setUpAll(() async {
    HttpOverrides.global = null;
    SharedPreferences.setMockInitialValues({});
    prefs = await SharedPreferences.getInstance();

    viewer = nostr.Keys.generate();
    takenHandleAttacker = nostr.Keys.generate();
    offDomainAttacker = nostr.Keys.generate();
    bareHandleAttacker = nostr.Keys.generate();
    verifiedMember = nostr.Keys.generate();

    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    relay = await _CommunityRelay.start(
      bindings: {
        // Assigned to someone else, so the attackers' copies are not theirs.
        'alice': 'f' * 64,
        'sam': verifiedMember.public,
      },
      events: [
        _profileEvent(
          takenHandleAttacker,
          createdAt: now - 30,
          content: {'display_name': 'Stale Pat', 'nip05': verifiedHandle},
        ),
        _profileEvent(
          takenHandleAttacker,
          createdAt: now,
          content: {
            'display_name': takenDisplayName,
            'nip05': ' Alice@127.0.0.1 ',
          },
        ),
        _profileEvent(
          offDomainAttacker,
          createdAt: now,
          content: {
            'display_name': offDomainDisplayName,
            'nip05': offDomainHandle,
          },
        ),
        _profileEvent(
          bareHandleAttacker,
          createdAt: now,
          content: {'nip05': takenHandle},
        ),
        _profileEvent(
          verifiedMember,
          createdAt: now,
          content: {'nip05': 'Sam@127.0.0.1'},
        ),
        _channelEvent(
          author: viewer,
          kind: 39002,
          createdAt: now,
          tags: [
            ['d', 'dm-spoofed'],
            ['p', viewer.public],
            ['p', bareHandleAttacker.public],
          ],
        ),
        _channelEvent(
          author: viewer,
          kind: 39000,
          createdAt: now,
          tags: [
            ['d', 'dm-spoofed'],
            ['name', 'DM'],
            ['t', 'dm'],
            ['p', viewer.public],
            ['p', bareHandleAttacker.public],
          ],
        ),
        _channelEvent(
          author: viewer,
          kind: 39002,
          createdAt: now,
          tags: [
            ['d', 'dm-verified'],
            ['p', viewer.public],
            ['p', verifiedMember.public],
          ],
        ),
        _channelEvent(
          author: viewer,
          kind: 39000,
          createdAt: now,
          tags: [
            ['d', 'dm-verified'],
            ['name', 'DM'],
            ['t', 'dm'],
            ['p', viewer.public],
            ['p', verifiedMember.public],
          ],
        ),
      ],
    );
  });

  tearDownAll(() async {
    await relay.close();
  });

  Future<ProviderContainer> connectedContainer() async {
    final container = _container(relay: relay, viewer: viewer, prefs: prefs);
    final deadline = DateTime.now().add(const Duration(seconds: 8));
    while (DateTime.now().isBefore(deadline)) {
      if (container.read(relaySessionProvider).status ==
          SessionStatus.connected) {
        return container;
      }
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    fail('mobile relay session did not connect to the community relay');
  }

  testWidgets(
    'profile sheet and Pulse author hide a handle the community did not assign',
    (tester) async {
      final container = await tester.runAsync(connectedContainer);
      expect(container, isNotNull);
      addTearDown(container!.dispose);

      await _pumpSheet(tester, container, verifiedMember.public);
      expect(_presentsHandle(_visibleText(tester), verifiedHandle), isTrue);

      await _pumpSheet(tester, container, takenHandleAttacker.public);
      expect(_visibleText(tester), contains(takenDisplayName));
      expect(_presentsHandle(_visibleText(tester), takenHandle), isFalse);
      expect(_presentsHandle(_visibleText(tester), verifiedHandle), isFalse);
      expect(_presentsHandle(_visibleText(tester), offDomainHandle), isFalse);

      await _pumpSheet(tester, container, offDomainAttacker.public);
      expect(_visibleText(tester), contains(offDomainDisplayName));
      expect(_presentsHandle(_visibleText(tester), offDomainHandle), isFalse);

      await tester.pumpWidget(
        _app(
          container,
          home: NoteCard(
            note: UserNote(
              id: 'note-spoofed',
              pubkey: takenHandleAttacker.public,
              createdAt: 1_700_000_000,
              content: 'hello from pulse',
              tags: const [],
            ),
            reaction: const PulseReactionState(
              count: 0,
              reactedByCurrentUser: false,
            ),
          ),
        ),
      );
      await _settleProfileReads(tester);
      expect(_visibleText(tester), contains(takenDisplayName));
      expect(_presentsHandle(_visibleText(tester), takenHandle), isFalse);

      await tester.tap(find.text(takenDisplayName));
      await tester.pump();
      await _settleProfileReads(tester);
      expect(_presentsHandle(_visibleText(tester), takenHandle), isFalse);
      expect(_presentsHandle(_visibleText(tester), verifiedHandle), isFalse);
    },
  );

  testWidgets(
    'channel, thread, search, activity, and system author lines hide an unassigned handle',
    (tester) async {
      final container = await tester.runAsync(connectedContainer);
      expect(container, isNotNull);
      addTearDown(container!.dispose);

      await tester.pumpWidget(
        _app(
          container,
          home: Column(
            children: [
              _ChannelMessageAuthor(pubkey: takenHandleAttacker.public),
              _ChannelMessageAuthor(pubkey: offDomainAttacker.public),
              _ChannelMessageAuthor(pubkey: bareHandleAttacker.public),
              _ChannelMessageAuthor(pubkey: verifiedMember.public),
            ],
          ),
        ),
      );
      await _settleProfileReads(tester);

      final texts = _visibleText(tester);
      expect(texts, contains(takenDisplayName));
      expect(texts, contains(offDomainDisplayName));
      expect(_presentsHandle(texts, verifiedHandle), isTrue);
      expect(_presentsHandle(texts, takenHandle), isFalse);
      expect(_presentsHandle(texts, offDomainHandle), isFalse);

      final profiles = container.read(userCacheProvider);
      expect(
        _presentsHandle(
          messageUsernameLabel(profiles[takenHandleAttacker.public]),
          takenHandle,
        ),
        isFalse,
      );
      expect(
        _presentsHandle(
          messageUsernameLabel(profiles[offDomainAttacker.public]),
          offDomainHandle,
        ),
        isFalse,
      );
      expect(
        _presentsHandle(
          messageUsernameLabel(profiles[verifiedMember.public]),
          verifiedHandle,
        ),
        isTrue,
      );
      expect(profiles.containsKey(bareHandleAttacker.public), isTrue);
      expect(
        _presentsHandle(
          formatOwnerLabel(bareHandleAttacker.public, viewer.public, profiles),
          takenHandle,
        ),
        isFalse,
      );
    },
  );

  test(
    'directory, mentions, and direct-message titles follow the community document',
    () async {
      final container = await connectedContainer();
      addTearDown(container.dispose);

      final directory = await container.read(
        relayDirectoryUsersProvider.future,
      );
      final taken = _userNamed(directory, takenHandleAttacker.public);
      final offDomain = _userNamed(directory, offDomainAttacker.public);
      final bare = _userNamed(directory, bareHandleAttacker.public);
      final verified = _userNamed(directory, verifiedMember.public);

      expect(_identityPresents(verified, verifiedHandle), isTrue);
      expect(taken.label, takenDisplayName);
      expect(_identityPresents(taken, takenHandle), isFalse);
      expect(_identityPresents(offDomain, offDomainHandle), isFalse);
      expect(_identityPresents(bare, takenHandle), isFalse);

      final searched = await container
          .read(relayDirectorySearchProvider('alice@').future)
          .timeout(const Duration(seconds: 8));
      expect(
        searched.map((user) => user.pubkey),
        contains(takenHandleAttacker.public),
      );
      for (final user in searched) {
        expect(_identityPresents(user, takenHandle), isFalse);
        expect(_identityPresents(user, offDomainHandle), isFalse);
      }
    },
  );

  test('mention suggestions follow the community document', () async {
    final container = await connectedContainer();
    addTearDown(container.dispose);

    final verifiedMentions = await _keepAlive(
      container,
      mentionUserSearchProvider('sam@'),
    );
    final verifiedLabels = buildMentionCandidates(
      members: const [],
      relayAgents: const [],
      sharedChannelIds: const {},
      userCache: const {},
      ownerByAgentPubkey: const {},
      searchResults: verifiedMentions,
    ).map((candidate) => candidate.secondaryLabel);
    expect(
      verifiedLabels.any((label) => _presentsHandle(label, verifiedHandle)),
      isTrue,
    );

    final mentionHits = await _keepAlive(
      container,
      mentionUserSearchProvider(takenDisplayName),
    );
    expect(mentionHits, isNotEmpty);
    final mentionLabels = buildMentionCandidates(
      members: const [],
      relayAgents: const [],
      sharedChannelIds: const {},
      userCache: const {},
      ownerByAgentPubkey: const {},
      searchResults: mentionHits,
    ).map((candidate) => candidate.secondaryLabel);
    for (final label in mentionLabels) {
      expect(_presentsHandle(label, takenHandle), isFalse);
      expect(_presentsHandle(label, offDomainHandle), isFalse);
    }
  });

  test('direct-message titles follow the community document', () async {
    final container = await connectedContainer();
    addTearDown(container.dispose);

    final channels = await container
        .read(channelsProvider.future)
        .timeout(const Duration(seconds: 8));
    final spoofedDm = channels.singleWhere(
      (channel) => channel.id == 'dm-spoofed',
    );
    final verifiedDm = channels.singleWhere(
      (channel) => channel.id == 'dm-verified',
    );
    final spoofedLabel = resolveDmChannelDisplayLabel(
      spoofedDm,
      currentPubkey: viewer.public,
    );
    final verifiedLabel = resolveDmChannelDisplayLabel(
      verifiedDm,
      currentPubkey: viewer.public,
    );
    expect(_presentsHandle(verifiedLabel, verifiedHandle), isTrue);
    expect(_presentsHandle(spoofedLabel, takenHandle), isFalse);
    expect(_presentsHandle(spoofedLabel, offDomainHandle), isFalse);
  });
}

/// Author row wired the same way as channel messages, threads, search hits,
/// activity inbox rows, and system rows: the cache profile, then
/// [messageUsernameLabel].
class _ChannelMessageAuthor extends ConsumerWidget {
  const _ChannelMessageAuthor({required this.pubkey});

  final String pubkey;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final pk = pubkey.toLowerCase();
    final profile =
        ref.watch(userCacheProvider.select((cache) => cache[pk])) ??
        ref.read(userCacheProvider.notifier).get(pk);
    return MessageAuthorMeta(
      displayName: profile?.label ?? pk,
      username: messageUsernameLabel(profile),
      timestamp: 'now',
      nameColor: Colors.black,
      metadataColor: Colors.grey,
    );
  }
}

Future<List<UserProfile>> _keepAlive(
  ProviderContainer container,
  FutureProvider<List<UserProfile>> provider,
) async {
  final subscription = container.listen(provider, (_, _) {});
  try {
    return await container
        .read(provider.future)
        .timeout(const Duration(seconds: 8));
  } finally {
    subscription.close();
  }
}

DirectoryUser _userNamed(List<DirectoryUser> users, String pubkey) {
  return users.singleWhere(
    (user) => user.pubkey == pubkey.toLowerCase(),
    orElse: () => fail('directory omitted $pubkey'),
  );
}

String _visibleText(WidgetTester tester) {
  return tester
      .widgetList<Text>(find.byType(Text))
      .map((text) => text.data ?? '')
      .join('\n');
}

bool _identityPresents(DirectoryUser user, String handle) {
  return _presentsHandle(user.label, handle) ||
      _presentsHandle(user.secondaryLabel, handle);
}

bool _presentsHandle(String? shown, String handle) {
  if (shown == null || shown.isEmpty) return false;
  final normalized = shown.toLowerCase().replaceAll(RegExp(r'\s+'), '');
  final expected = handle.toLowerCase().replaceAll(RegExp(r'\s+'), '');
  return normalized.contains(expected);
}

Future<void> _pumpSheet(
  WidgetTester tester,
  ProviderContainer container,
  String pubkey,
) async {
  await tester.pumpWidget(
    _app(container, home: UserProfileSheet(pubkey: pubkey)),
  );
  await _settleProfileReads(tester);
}

Future<void> _settleProfileReads(WidgetTester tester) async {
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 80));
  await tester.runAsync(
    () => Future<void>.delayed(const Duration(milliseconds: 400)),
  );
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 50));
}

Widget _app(ProviderContainer container, {required Widget home}) {
  return UncontrolledProviderScope(
    container: container,
    child: MaterialApp(
      theme: AppTheme.light(),
      home: Scaffold(body: home),
    ),
  );
}

ProviderContainer _container({
  required _CommunityRelay relay,
  required nostr.Keys viewer,
  required SharedPreferences prefs,
}) {
  return ProviderContainer(
    retry: (_, _) => null,
    overrides: [
      savedPrefsProvider.overrideWithValue(prefs),
      appLifecycleProvider.overrideWith(_ResumedLifecycle.new),
      authProvider.overrideWith(_AuthenticatedAuth.new),
      activeCommunityProvider.overrideWith((ref) async => null),
      relayConfigProvider.overrideWith(
        () => _FixedRelayConfig(relay.baseUrl, viewer.nsec),
      ),
    ],
  );
}

class _AuthenticatedAuth extends AuthNotifier {
  @override
  Future<AuthState> build() async {
    return const AuthState(status: AuthStatus.authenticated);
  }
}

class _FixedRelayConfig extends RelayConfigNotifier {
  _FixedRelayConfig(this._url, this._nsec);

  final String _url;
  final String _nsec;

  @override
  RelayConfig build() => RelayConfig(baseUrl: _url, nsec: _nsec);
}

class _ResumedLifecycle extends AppLifecycleNotifier {
  @override
  AppLifecycleState build() => AppLifecycleState.resumed;
}

Map<String, dynamic> _profileEvent(
  nostr.Keys author, {
  required int createdAt,
  required Map<String, String> content,
}) {
  return nostr.Event.from(
    kind: 0,
    content: jsonEncode(content),
    secretKey: author.secret,
    createdAt: createdAt,
  ).toMap();
}

Map<String, dynamic> _channelEvent({
  required nostr.Keys author,
  required int kind,
  required int createdAt,
  required List<List<String>> tags,
}) {
  return nostr.Event.from(
    kind: kind,
    content: '',
    tags: tags,
    secretKey: author.secret,
    createdAt: createdAt,
  ).toMap();
}

/// Speaks the mobile client's relay subset: NIP-42 accept-any AUTH, REQ/EOSE
/// for stored events, `POST /query` for the same events, and
/// `GET /.well-known/nostr.json?name=` in the shape of the relay's NIP-05
/// document (bound name → pubkey, otherwise an empty names map).
class _CommunityRelay {
  _CommunityRelay._(this._server, this._bindings, this._events);

  final HttpServer _server;
  final Map<String, String> _bindings;
  final List<Map<String, dynamic>> _events;

  String get baseUrl => 'http://${_server.address.host}:${_server.port}';

  static Future<_CommunityRelay> start({
    required Map<String, String> bindings,
    required List<Map<String, dynamic>> events,
  }) async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final relay = _CommunityRelay._(server, bindings, events);
    server.listen(relay._handle);
    return relay;
  }

  Future<void> close() => _server.close(force: true);

  Future<void> _handle(HttpRequest request) async {
    if (WebSocketTransformer.isUpgradeRequest(request)) {
      final socket = await WebSocketTransformer.upgrade(request);
      socket.add(jsonEncode(['AUTH', 'community-challenge']));
      socket.listen((Object? message) {
        if (message is! String) return;
        final decoded = jsonDecode(message);
        if (decoded is! List || decoded.isEmpty) return;
        final type = decoded.first;
        if (type == 'AUTH' && decoded.length > 1 && decoded[1] is Map) {
          final event = Map<String, dynamic>.from(decoded[1] as Map);
          socket.add(jsonEncode(['OK', event['id'], true, '']));
        } else if (type == 'REQ' && decoded.length > 2) {
          final subId = decoded[1].toString();
          final filters = decoded
              .skip(2)
              .whereType<Map>()
              .map(Map<String, dynamic>.from);
          final matched = _matching(filters).toList();
          for (final event in matched) {
            socket.add(jsonEncode(['EVENT', subId, event]));
          }
          socket.add(jsonEncode(['EOSE', subId]));
        } else if (type == 'EVENT' && decoded.length > 1 && decoded[1] is Map) {
          final event = Map<String, dynamic>.from(decoded[1] as Map);
          socket.add(jsonEncode(['OK', event['id'], true, '']));
        }
      });
      return;
    }

    if (request.method == 'GET' &&
        request.uri.path == '/.well-known/nostr.json') {
      final name = request.uri.queryParameters['name']?.trim().toLowerCase();
      final pubkey = name == null ? null : _bindings[name];
      final body = pubkey == null
          ? {'names': <String, String>{}, 'relays': <String, List<String>>{}}
          : {
              'names': {name: pubkey},
              'relays': {pubkey: <String>[]},
            };
      request.response.headers.contentType = ContentType.json;
      request.response.write(jsonEncode(body));
      await request.response.close();
      return;
    }

    if (request.method == 'POST' && request.uri.path == '/query') {
      final raw = await utf8.decoder.bind(request).join();
      final decoded = jsonDecode(raw);
      final filters = decoded is List
          ? decoded.whereType<Map>().map(Map<String, dynamic>.from)
          : const Iterable<Map<String, dynamic>>.empty();
      request.response.headers.contentType = ContentType.json;
      request.response.write(jsonEncode(_matching(filters).toList()));
      await request.response.close();
      return;
    }

    request.response.statusCode = HttpStatus.notFound;
    await request.response.close();
  }

  Iterable<Map<String, dynamic>> _matching(
    Iterable<Map<String, dynamic>> filters,
  ) sync* {
    final seen = <String>{};
    for (final filter in filters) {
      for (final event in _events) {
        if (!_eventMatches(event, filter)) continue;
        final id = event['id']?.toString() ?? '';
        if (!seen.add(id)) continue;
        yield event;
      }
    }
  }

  bool _eventMatches(Map<String, dynamic> event, Map<String, dynamic> filter) {
    final kinds = filter['kinds'];
    if (kinds is List && kinds.isNotEmpty) {
      final kind = event['kind'];
      if (!kinds.map((value) => value.toString()).contains(kind.toString())) {
        return false;
      }
    }
    final authors = filter['authors'];
    if (authors is List && authors.isNotEmpty) {
      final pubkey = event['pubkey']?.toString().toLowerCase();
      final allowed = authors.map((value) => value.toString().toLowerCase());
      if (!allowed.contains(pubkey)) return false;
    }
    final search = filter['search'];
    if (search is String && search.trim().isNotEmpty) {
      final haystack = '${event['content'] ?? ''}'.toLowerCase();
      if (!haystack.contains(search.trim().toLowerCase())) return false;
    }
    for (final entry in filter.entries) {
      final key = entry.key;
      if (!key.startsWith('#') || entry.value is! List) continue;
      final tagName = key.substring(1);
      final wanted = (entry.value as List).map((value) => value.toString());
      final tags = event['tags'];
      if (tags is! List) return false;
      final matched = tags.whereType<List>().any(
        (tag) =>
            tag.isNotEmpty &&
            tag.first.toString() == tagName &&
            tag.length > 1 &&
            wanted.contains(tag[1].toString()),
      );
      if (!matched) return false;
    }
    return true;
  }
}
