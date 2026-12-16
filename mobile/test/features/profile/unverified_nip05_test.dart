import 'package:buzz/shared/relay/nostr_models.dart';
import 'package:flutter_test/flutter_test.dart';

/// Kind 0 `nip05` is a self-signed claim. Parsing a profile must not present
/// a handle the community directory did not bind to that pubkey.
void main() {
  const victimHandle = 'alice@community.example';
  const offDomainHandle = 'ceo@company.test';
  final attackerPubkey = 'ab' * 32;

  NostrEvent kind0(String nip05) {
    return NostrEvent(
      id: 'cd' * 32,
      pubkey: attackerPubkey,
      createdAt: 2_000,
      kind: 0,
      tags: const [],
      content: '{"display_name":"Mallory","nip05":"$nip05"}',
      sig: 'ef' * 64,
    );
  }

  bool presentsUnboundHandle(String? actual, String claimed) {
    if (actual == null) return false;
    final trimmed = actual.trim();
    if (trimmed.isEmpty) return false;
    final claimedTrimmed = claimed.trim();
    if (trimmed.toLowerCase() == claimedTrimmed.toLowerCase()) return true;
    final actualLocal = trimmed.split('@').first;
    final claimedLocal = claimedTrimmed.split('@').first;
    return claimedLocal.isNotEmpty &&
        actualLocal.toLowerCase() == claimedLocal.toLowerCase();
  }

  void expectHandleNotPresented(String? actual, String claimed) {
    expect(
      presentsUnboundHandle(actual, claimed),
      isFalse,
      reason: 'unbound nip05 claim $claimed was presented as $actual',
    );
  }

  test('profile parse does not present another member handle', () {
    final profile = ProfileData.fromEvent(kind0(victimHandle));
    expect(profile.pubkey, attackerPubkey);
    expect(profile.displayName, 'Mallory');
    expectHandleNotPresented(profile.nip05, victimHandle);
  });

  test('profile parse does not present an off-domain handle', () {
    final profile = ProfileData.fromEvent(kind0(offDomainHandle));
    expectHandleNotPresented(profile.nip05, offDomainHandle);
  });

  test('profile parse does not present a case or whitespace variant', () {
    final profile = ProfileData.fromEvent(kind0('  Alice@Community.Example  '));
    expectHandleNotPresented(profile.nip05, victimHandle);
  });
}
