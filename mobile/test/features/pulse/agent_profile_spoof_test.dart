import 'dart:convert';
import 'dart:typed_data';

import 'package:buzz/features/pulse/note_card.dart';
import 'package:buzz/features/pulse/pulse_page.dart';
import 'package:buzz/features/pulse/pulse_provider.dart';
import 'package:buzz/shared/community/community_provider.dart';
import 'package:buzz/shared/crypto/nip_oa.dart';
import 'package:buzz/shared/relay/relay.dart';
import 'package:buzz/shared/theme/theme.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hooks_riverpod/hooks_riverpod.dart';
import 'package:lucide_icons_flutter/lucide_icons.dart';
import 'package:nostr/nostr.dart' as nostr;
import 'package:pointycastle/digests/sha256.dart';

/// A community member publishes kind 10100 (the event the relay accepts for a
/// member's channel-add policy) and names another member in a `p` tag.
/// Pulse must not treat that member, or the signer, as an agent unless a
/// relay membership record gives them the bot role or their kind 0 profile
/// carries a verified owner attestation.
void main() {
  testWidgets(
    'kind 10100 profile tags do not place another member in Pulse agents',
    (tester) async {
      final attacker = nostr.Keys.generate();
      final victim = nostr.Keys.generate();
      final bystander = nostr.Keys.generate();
      final attestedAgent = nostr.Keys.generate();
      final attestedOwner = nostr.Keys.generate();
      final relayBot = nostr.Keys.generate();
      final relay = nostr.Keys.generate();

      final attackerPubkey = attacker.public.toLowerCase();
      final victimPubkey = victim.public.toLowerCase();
      final bystanderPubkey = bystander.public.toLowerCase();
      final attestedPubkey = attestedAgent.public.toLowerCase();
      final botPubkey = relayBot.public.toLowerCase();

      const victimNote = 'victim-public-note';
      const attackerNote = 'attacker-public-note';
      const bystanderNote = 'bystander-public-note';
      const attestedNote = 'attested-agent-note';
      const botNote = 'relay-bot-note';

      final validAuth = _authTag(attestedOwner, attestedPubkey);
      final store = _RelayEventStore([
        _signed(
          attacker,
          kind: 10100,
          content: jsonEncode({'channel_add_policy': 'anyone'}),
          tags: [
            ['p', victimPubkey, ''],
            ['p', bystanderPubkey],
          ],
          createdAt: 1_700_000_100,
        ),
        _signed(
          attacker,
          kind: 0,
          content: jsonEncode({'name': 'Attacker'}),
          // Auth tag bound to a different key. Possession of the tag is not
          // an attestation for this profile.
          tags: [_authTag(attestedOwner, attestedPubkey)],
          createdAt: 1_700_000_090,
        ),
        _signed(
          attestedAgent,
          kind: 10100,
          content: jsonEncode({'channel_add_policy': 'owner_only'}),
          tags: const [],
          createdAt: 1_700_000_080,
        ),
        _signed(
          attestedAgent,
          kind: 0,
          content: jsonEncode({'name': 'Attested agent'}),
          tags: [validAuth],
          createdAt: 1_700_000_070,
        ),
        _signed(
          relay,
          kind: 13534,
          content: '',
          tags: [
            ['-'],
            ['member', botPubkey, 'bot'],
            ['member', victimPubkey, 'member'],
            ['member', attackerPubkey, 'member'],
            ['p', bystanderPubkey, '', 'member'],
          ],
          createdAt: 1_700_000_110,
        ),
        _signed(
          victim,
          kind: EventKind.note,
          content: victimNote,
          tags: const [],
          createdAt: 1_700_000_050,
        ),
        _signed(
          attacker,
          kind: EventKind.note,
          content: attackerNote,
          tags: const [],
          createdAt: 1_700_000_040,
        ),
        _signed(
          bystander,
          kind: EventKind.note,
          content: bystanderNote,
          tags: const [],
          createdAt: 1_700_000_030,
        ),
        _signed(
          attestedAgent,
          kind: EventKind.note,
          content: attestedNote,
          tags: const [],
          createdAt: 1_700_000_020,
        ),
        _signed(
          relayBot,
          kind: EventKind.note,
          content: botNote,
          tags: const [],
          createdAt: 1_700_000_010,
        ),
      ]);

      expect(
        verifiedOaOwnerPubkey([validAuth], attestedPubkey),
        attestedOwner.public.toLowerCase(),
      );
      expect(verifiedOaOwnerPubkey([validAuth], attackerPubkey), isNull);

      final session = _StoredRelaySession(store);
      final container = ProviderContainer(
        overrides: [
          relaySessionProvider.overrideWith(() => session),
          activeCommunityProvider.overrideWith((ref) async => null),
        ],
      );
      addTearDown(container.dispose);

      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(800, 2400);
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);

      await tester.pumpWidget(
        UncontrolledProviderScope(
          container: container,
          child: MaterialApp(theme: AppTheme.light(), home: const PulsePage()),
        ),
      );
      await container.read(globalNotesProvider.future);
      await container.read(agentPubkeysProvider.future);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 100));
      await tester.pump();

      expect(find.text(victimNote), findsOneWidget);
      expect(find.text(attackerNote), findsOneWidget);
      expect(find.text(botNote), findsOneWidget);
      expect(find.text(attestedNote), findsOneWidget);
      expect(_botBadge(botNote), findsOneWidget);
      expect(_botBadge(attestedNote), findsOneWidget);
      expect(_botBadge(victimNote), findsNothing);
      expect(_botBadge(attackerNote), findsNothing);
      expect(_botBadge(bystanderNote), findsNothing);

      container.invalidate(agentPubkeysProvider);
      container.invalidate(agentNotesProvider);
      final agentPubkeys = await container.read(agentPubkeysProvider.future);
      final agentNotes = await container.read(agentNotesProvider.future);
      await tester.pump();

      expect(
        agentPubkeys,
        isNot(contains(victimPubkey)),
        reason:
            'a p tag on another member\'s kind 10100 classified $victimPubkey',
      );
      expect(agentPubkeys, isNot(contains(bystanderPubkey)));
      expect(
        agentPubkeys,
        isNot(contains(attackerPubkey)),
        reason:
            'kind 10100 signed by a member without a bot role or verified '
            'owner attestation classified $attackerPubkey',
      );
      expect(agentPubkeys, contains(botPubkey));
      expect(agentPubkeys, contains(attestedPubkey));

      final agentAuthors = agentNotes.map((note) => note.pubkey).toSet();
      expect(agentAuthors, isNot(contains(victimPubkey)));
      expect(agentAuthors, isNot(contains(bystanderPubkey)));
      expect(agentAuthors, isNot(contains(attackerPubkey)));
      expect(agentAuthors, contains(botPubkey));
      expect(agentAuthors, contains(attestedPubkey));

      await tester.tap(find.widgetWithText(FilterChip, 'Agents'));
      await tester.pump();
      await tester.pump();

      expect(find.text(victimNote), findsNothing);
      expect(find.text(attackerNote), findsNothing);
      expect(find.text(bystanderNote), findsNothing);
      expect(find.text(botNote), findsOneWidget);
      expect(find.text(attestedNote), findsOneWidget);
    },
  );
}

Finder _botBadge(String noteContent) {
  final card = find.ancestor(
    of: find.text(noteContent),
    matching: find.byType(NoteCard),
  );
  return find.descendant(of: card, matching: find.byIcon(LucideIcons.bot));
}

List<String> _authTag(nostr.Keys owner, String agentPubkey) {
  final agent = agentPubkey.toLowerCase();
  final digest = SHA256Digest().process(
    Uint8List.fromList(utf8.encode('nostr:agent-auth:$agent:')),
  );
  final message = digest
      .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
      .join();
  final signature = nostr.Schnorr.sign(
    secretKey: owner.secret,
    message: message,
  );
  return ['auth', owner.public.toLowerCase(), '', signature];
}

NostrEvent _signed(
  nostr.Keys keys, {
  required int kind,
  required String content,
  required List<List<String>> tags,
  required int createdAt,
}) {
  final event = nostr.Event.from(
    kind: kind,
    content: content,
    tags: tags,
    secretKey: keys.secret,
    createdAt: createdAt,
  );
  return NostrEvent.fromJson(event.toMap());
}

class _RelayEventStore {
  final List<NostrEvent> events;

  _RelayEventStore(this.events);
}

class _StoredRelaySession extends RelaySessionNotifier {
  final _RelayEventStore store;

  _StoredRelaySession(this.store);

  @override
  SessionState build() => const SessionState(status: SessionStatus.connected);

  @override
  Future<List<NostrEvent>> fetchHistory(
    NostrFilter filter, {
    Duration timeout = const Duration(seconds: 8),
  }) async {
    final matched = [
      for (final event in store.events)
        if (_matches(filter, event)) event,
    ]..sort((a, b) => b.createdAt.compareTo(a.createdAt));
    if (matched.length <= filter.limit) return matched;
    return matched.sublist(0, filter.limit);
  }
}

bool _matches(NostrFilter filter, NostrEvent event) {
  if (filter.kinds.isNotEmpty && !filter.kinds.contains(event.kind)) {
    return false;
  }
  final authors = filter.authors;
  if (authors != null &&
      authors.isNotEmpty &&
      !authors.any(
        (author) => author.toLowerCase() == event.pubkey.toLowerCase(),
      )) {
    return false;
  }
  final ids = filter.ids;
  if (ids != null && ids.isNotEmpty && !ids.contains(event.id)) return false;
  if (filter.since != null && event.createdAt < filter.since!) return false;
  if (filter.until != null && event.createdAt > filter.until!) return false;
  for (final entry in filter.tags.entries) {
    final name = entry.key.startsWith('#') ? entry.key.substring(1) : entry.key;
    final values = entry.value.map((value) => value.toLowerCase()).toSet();
    final tagged = event.tags.any(
      (tag) =>
          tag.isNotEmpty &&
          tag[0] == name &&
          tag.length > 1 &&
          values.contains(tag[1].toLowerCase()),
    );
    if (!tagged) return false;
  }
  return true;
}
