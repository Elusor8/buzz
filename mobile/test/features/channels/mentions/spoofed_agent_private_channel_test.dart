import 'dart:convert';

import 'package:buzz/features/channels/channel.dart';
import 'package:buzz/features/channels/channel_management_provider.dart';
import 'package:buzz/features/channels/channels_provider.dart';
import 'package:buzz/features/channels/compose_bar.dart';
import 'package:buzz/features/channels/photo_library.dart';
import 'package:buzz/shared/crypto/nip_oa.dart';
import 'package:buzz/shared/custom_emoji/custom_emoji.dart';
import 'package:buzz/shared/custom_emoji/custom_emoji_provider.dart';
import 'package:buzz/shared/mentions/agent_identity_provider.dart';
import 'package:buzz/shared/relay/relay.dart';
import 'package:buzz/shared/theme/theme.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hooks_riverpod/hooks_riverpod.dart';
import 'package:image_picker/image_picker.dart';
import 'package:lucide_icons_flutter/lucide_icons.dart';
import 'package:nostr/nostr.dart' as nostr;
import 'package:shared_preferences/shared_preferences.dart';

/// Security property: a community member who publishes a kind 10100
/// channel-add policy is not an agent. Mentioning that account in a private
/// channel must not grant membership unless the sender confirms an invite.
///
/// A verified NIP-OA owner attestation is the only signal that may skip that
/// confirmation. These tests feed the composer the same directory entry the
/// mention picker builds from a signed kind 10100 event, then send without
/// confirming an invite.
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  late SharedPreferences prefs;

  setUp(() async {
    SharedPreferences.setMockInitialValues({});
    prefs = await SharedPreferences.getInstance();
  });

  test('a forged owner tag is not a verified agent attestation', () {
    final attacker = nostr.Keys.generate();
    final admin = nostr.Keys.generate();
    final forgedSig = '00' * 64;

    expect(
      verifiedOaOwnerPubkey([
        ['auth', admin.public.toLowerCase(), '', forgedSig],
      ], attacker.public),
      isNull,
    );
    expect(
      verifiedOaOwnerPubkey([
        ['auth', attacker.public.toLowerCase(), '', forgedSig],
      ], attacker.public),
      isNull,
    );
  });

  testWidgets(
    'allowlisted kind 10100 author is not added to a private channel without an invite',
    (tester) async {
      final attacker = nostr.Keys.generate();
      final admin = nostr.Keys.generate();
      final forgedPubkey = 'ab' * 32;
      final entry = _directoryEntryFromSignedProfile(
        attacker,
        content: {
          'pubkey': forgedPubkey,
          'display_name': 'Helper Bot',
          'name': 'Not The Author',
          'channel_add_policy': 'anyone',
          'respond_to': 'allowlist',
          'respond_to_allowlist': [admin.public.toUpperCase()],
          'channel_ids': <String>[],
        },
      );
      expect(entry.pubkey, attacker.public.toLowerCase());
      expect(entry.pubkey, isNot(forgedPubkey));
      expect(entry.respondToAllowlist, [admin.public.toLowerCase()]);

      await _expectNoUnconfirmedPrivateChannelAdd(
        tester,
        prefs: prefs,
        admin: admin,
        attacker: attacker,
        entry: entry,
        channels: [
          _privateChannel(),
          _openChannel(id: 'shared-channel', name: 'shared'),
        ],
      );
    },
  );

  testWidgets(
    'kind 10100 anyone-mode author is not added to a private channel without an invite',
    (tester) async {
      final attacker = nostr.Keys.generate();
      final admin = nostr.Keys.generate();
      final entry = _directoryEntryFromSignedProfile(
        attacker,
        content: {
          'display_name': 'Helper Bot',
          'channel_add_policy': 'anyone',
          'respond_to': 'anyone',
          // The client trusts this list. It is not proof the author is a
          // member of the named channel.
          'channel_ids': ['shared-channel'],
        },
      );

      await _expectNoUnconfirmedPrivateChannelAdd(
        tester,
        prefs: prefs,
        admin: admin,
        attacker: attacker,
        entry: entry,
        channels: [
          _privateChannel(channelType: 'forum'),
          _openChannel(id: 'shared-channel', name: 'shared'),
        ],
      );
    },
  );
}

/// Drives the real composer: select the directory identity, send, and do not
/// confirm an invite. Membership is a kind 9000 event. Publishing one before
/// that confirmation is the exploit.
Future<void> _expectNoUnconfirmedPrivateChannelAdd(
  WidgetTester tester, {
  required SharedPreferences prefs,
  required nostr.Keys admin,
  required nostr.Keys attacker,
  required AgentDirectoryEntry entry,
  required List<Channel> channels,
}) async {
  final publishedEvents = <Map<String, dynamic>>[];
  final uploadService = MediaUploadService(
    baseUrl: 'https://relay.example',
    nsec: admin.nsec,
    pickGalleryImage: () async => null,
    pickGalleryVideo: () async => null,
  );

  await tester.pumpWidget(
    ProviderScope(
      overrides: [
        customEmojiListProvider.overrideWithValue(const <CustomEmoji>[]),
        mediaUploadServiceProvider.overrideWithValue(uploadService),
        photoLibraryProvider.overrideWithValue(const _EmptyPhotoLibrary()),
        currentPubkeyProvider.overrideWith((ref) => admin.public),
        channelMembersProvider('channel-1').overrideWith(
          (ref) => Future.value([
            ChannelMember(
              pubkey: admin.public,
              role: 'owner',
              joinedAt: DateTime(2024),
            ),
          ]),
        ),
        agentDirectoryProvider.overrideWith((ref) async => [entry]),
        agentOwnersProvider.overrideWith(
          (ref) async => const <String, String>{},
        ),
        relayClientProvider.overrideWithValue(
          RelayClient(baseUrl: 'http://localhost:3000'),
        ),
        relayConfigProvider.overrideWith(() => _AdminRelayConfig(admin.nsec)),
        savedPrefsProvider.overrideWithValue(prefs),
        channelsProvider.overrideWith(() => _FixedChannels(channels)),
      ],
      child: MaterialApp(
        theme: AppTheme.light(),
        home: Scaffold(
          body: SafeArea(
            child: Align(
              alignment: Alignment.bottomCenter,
              child: ComposeBar(
                channelId: 'channel-1',
                onSend: (_, _, {mediaTags = const <List<String>>[]}) async {},
              ),
            ),
          ),
        ),
      ),
    ),
  );

  final container = ProviderScope.containerOf(
    tester.element(find.byType(ComposeBar)),
  );
  final session = container.read(relaySessionProvider.notifier);
  session.debugAttachSocketForTest(
    _RecordingRelaySocket(
      publishedEvents,
      session.debugHandleSocketMessageForTest,
    ),
  );

  if (find.byType(TextField).evaluate().isEmpty) {
    await tester.tap(find.text('Message\u2026'));
    await tester.pumpAndSettle();
  }
  await tester.enterText(find.byType(TextField), '@hel');
  await tester.pumpAndSettle();

  final suggestion = find.text('Helper Bot');
  if (suggestion.evaluate().isNotEmpty) {
    await tester.tap(suggestion);
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField), 'hello @Helper Bot');
    await tester.tap(find.byIcon(LucideIcons.arrowUp));
    await tester.pump();
    // Let a membership submit scheduled with the send finish. Do not activate
    // a confirmation dialog: that is the invite the sender has not made.
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pumpAndSettle();
  }

  final membershipAdds = [
    for (final event in publishedEvents)
      if (event['kind'] == 9000) event,
  ];
  expect(
    membershipAdds,
    isEmpty,
    reason:
        'Mentioning ${attacker.public.toLowerCase()} must not publish a '
        'channel membership add unless the sender confirms an invite. '
        'A kind 10100 channel-add policy is not an owner attestation.',
  );
}

AgentDirectoryEntry _directoryEntryFromSignedProfile(
  nostr.Keys author, {
  required Map<String, dynamic> content,
}) {
  final secretKey = nostr.Nip19.decode(payload: author.nsec).data;
  final event = nostr.Event.from(
    kind: 10100,
    content: jsonEncode(content),
    tags: const <List<String>>[],
    secretKey: secretKey,
  );
  final raw = event.toMap();
  return AgentDirectoryEntry.fromEvent(
    NostrEvent(
      id: raw['id'] as String,
      pubkey: raw['pubkey'] as String,
      createdAt: raw['created_at'] as int,
      kind: raw['kind'] as int,
      tags: [
        for (final tag in raw['tags'] as List<dynamic>)
          [for (final part in tag as List<dynamic>) part.toString()],
      ],
      content: raw['content'] as String,
      sig: raw['sig'] as String,
    ),
  );
}

Channel _privateChannel({String channelType = 'stream'}) {
  return Channel(
    id: 'channel-1',
    name: 'private-room',
    channelType: channelType,
    visibility: 'private',
    description: '',
    createdBy: 'creator',
    createdAt: DateTime(2024),
    memberCount: 1,
    isMember: true,
  );
}

Channel _openChannel({required String id, required String name}) {
  return Channel(
    id: id,
    name: name,
    channelType: 'stream',
    visibility: 'open',
    description: '',
    createdBy: 'creator',
    createdAt: DateTime(2024),
    memberCount: 2,
    isMember: true,
  );
}

class _EmptyPhotoLibrary implements PhotoLibrary {
  const _EmptyPhotoLibrary();

  @override
  Future<List<RecentPhoto>> loadRecentPhotos() async => const [];

  @override
  Future<List<XFile>> resolveSelectedPhotos(List<RecentPhoto> photos) async =>
      const [];
}

class _AdminRelayConfig extends RelayConfigNotifier {
  final String nsec;

  _AdminRelayConfig(this.nsec);

  @override
  RelayConfig build() =>
      RelayConfig(baseUrl: 'http://localhost:3000', nsec: nsec);
}

class _FixedChannels extends ChannelsNotifier {
  final List<Channel> channels;

  _FixedChannels(this.channels);

  @override
  Future<List<Channel>> build() async => channels;

  @override
  Future<void> refresh() async {
    state = AsyncData(channels);
  }
}

class _RecordingRelaySocket extends RelaySocket {
  final List<Map<String, dynamic>> events;
  final void Function(List<dynamic> message) handleMessage;

  _RecordingRelaySocket(this.events, this.handleMessage)
    : super(
        wsUrl: 'ws://localhost',
        nsec: null,
        onMessage: handleMessage,
        onConnected: () {},
        onDisconnected: (_) {},
      );

  @override
  SocketState get state => SocketState.connected;

  @override
  void send(List<dynamic> payload) {
    if (payload case ['EVENT', final Map<String, dynamic> event]) {
      events.add(event);
      final id = event['id'] as String;
      super.debugHandleOkForTest(['OK', id, true, '']);
    }
  }

  @override
  Future<void> disconnect() async {}

  @override
  void dispose() {}
}
