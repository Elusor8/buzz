import 'package:nostr/nostr.dart' as nostr;

import 'nostr_models.dart';

/// Parses an event received from the relay and returns it only when its id
/// matches the NIP-01 serialization and its BIP-340 signature verifies
/// against its pubkey. Returns null for anything else.
///
/// The relay is not trusted to vouch for authorship: without this check a
/// relay (or anything able to inject frames) could attribute arbitrary
/// content to any member's pubkey.
NostrEvent? parseVerifiedRelayEvent(Object? json) {
  if (json is! Map<String, dynamic>) return null;
  final NostrEvent event;
  try {
    event = NostrEvent.fromJson(json);
  } catch (_) {
    return null;
  }
  if (!isAuthenticNostrEvent(event)) return null;
  return event;
}

/// Whether [event]'s id and signature are valid for its pubkey and content.
bool isAuthenticNostrEvent(NostrEvent event) {
  if (!_isLowerHex(event.id, 64) ||
      !_isLowerHex(event.pubkey, 64) ||
      !_isLowerHex(event.sig, 128)) {
    return false;
  }
  try {
    final verified = nostr.Event.fromMap(event.toJson(), verify: true);
    return verified.id == event.id &&
        verified.pubkey == event.pubkey &&
        verified.sig == event.sig;
  } catch (_) {
    return false;
  }
}

final _lowerHex = RegExp(r'^[0-9a-f]+$');

bool _isLowerHex(String value, int length) =>
    value.length == length && _lowerHex.hasMatch(value);
