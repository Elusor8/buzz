import 'dart:convert';
import 'dart:typed_data';

import 'package:buzz/features/pulse/pulse_provider.dart';
import 'package:buzz/shared/relay/relay.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:hooks_riverpod/hooks_riverpod.dart';
import 'package:nostr/nostr.dart' as nostr;
import 'package:pointycastle/digests/sha256.dart';

/// Any member may publish kind 10100, so neither its signer nor its tags may
/// make a pubkey an agent. Agents come from relay-only kind 13534 bot roles or
/// a verified NIP-OA attestation on the signer's own latest kind 0.
void main() {
  test(
    'kind 10100 signers and tags do not classify members as agents',
    () async {
      final attacker = nostr.Keys.generate();
      final victim = nostr.Keys.generate();
      final otherKey = nostr.Keys.generate();
      final agent = nostr.Keys.generate();
      final owner = nostr.Keys.generate();
      final bot = nostr.Keys.generate();
      final relay = nostr.Keys.generate();
      final v = victim.public.toLowerCase();
      final a = attacker.public.toLowerCase();
      final agentPk = agent.public.toLowerCase();
      final botPk = bot.public.toLowerCase();
      final store = _RelayEventStore([
        _signed(
          attacker,
          kind: 10100,
          content: '{}',
          tags: [
            ['p', v.toUpperCase()],
            ['p', v, '', 'bot'],
            ['member', v, 'bot'],
          ],
          createdAt: 10,
        ),
        // Self-attestation is rejected.
        _signed(
          attacker,
          kind: 0,
          content: '{}',
          tags: [_authTag(attacker, a)],
          createdAt: 11,
        ),
        // A superseded profile's attestation does not count.
        _signed(
          attacker,
          kind: 0,
          content: '{}',
          tags: [_authTag(otherKey, a)],
          createdAt: 5,
        ),
        // An attestation bound to another pubkey does not count.
        _signed(
          attacker,
          kind: 0,
          content: '{}',
          tags: [_authTag(attacker, v)],
          createdAt: 4,
        ),
        _signed(
          agent,
          kind: 10100,
          content: '{}',
          tags: const [],
          createdAt: 12,
        ),
        _signed(
          agent,
          kind: 0,
          content: '{}',
          tags: [_authTag(owner, agentPk)],
          createdAt: 13,
        ),
        _signed(
          relay,
          kind: 13534,
          content: '',
          tags: [
            ['member', botPk, 'bot'],
            ['member', v, 'member'],
            ['member', a, 'member'],
          ],
          createdAt: 20,
        ),
      ]);
      final container = ProviderContainer(
        overrides: [
          relaySessionProvider.overrideWith(() => _StoredRelaySession(store)),
        ],
      );
      addTearDown(container.dispose);

      final agents = await container.read(agentPubkeysProvider.future);

      expect(agents, isNot(contains(v)));
      expect(agents, isNot(contains(a)));
      expect(agents, containsAll([agentPk, botPk]));
    },
  );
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
