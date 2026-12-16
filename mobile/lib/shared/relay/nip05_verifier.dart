import 'dart:async';
import 'dart:convert';

import 'package:hooks_riverpod/hooks_riverpod.dart';
import 'package:http/http.dart' as http;

import 'nostr_models.dart';
import 'relay_provider.dart';

/// Canonical `local@domain` form of [claimed] when its domain is the host of
/// [baseUrl], mirroring the relay's `canonicalize_nip05`. Returns null for
/// malformed handles and for handles on any other domain, which this
/// community cannot vouch for.
String? canonicalCommunityNip05(String? claimed, String baseUrl) {
  final trimmed = claimed?.trim();
  if (trimmed == null || trimmed.isEmpty) return null;
  final at = trimmed.indexOf('@');
  if (at <= 0 || at == trimmed.length - 1) return null;
  final local = trimmed.substring(0, at).toLowerCase();
  final domain = trimmed.substring(at + 1).toLowerCase();
  final host = Uri.tryParse(baseUrl)?.host.toLowerCase() ?? '';
  if (host.isEmpty || domain != host) return null;
  return '$local@$domain';
}

/// Resolves the NIP-05 handle this community assigned to a pubkey.
///
/// The `nip05` string in a kind:0 profile is self-asserted: any member can
/// publish someone else's handle, or one on a domain the relay does not
/// control. A handle is only an identity once this community's
/// `/.well-known/nostr.json` binds it to the same pubkey.
class Nip05Verifier {
  Nip05Verifier({
    required this.baseUrl,
    http.Client? httpClient,
    this.cacheTtl = const Duration(minutes: 5),
    this.timeout = const Duration(seconds: 8),
  }) : _httpClient = httpClient;

  final String baseUrl;
  final Duration cacheTtl;
  final Duration timeout;
  final http.Client? _httpClient;
  final Map<String, ({Future<String?> pubkey, DateTime fetchedAt})> _byName =
      {};

  /// The canonical handle when the community binds [claimed] to [pubkey],
  /// otherwise null.
  Future<String?> verify(String pubkey, String? claimed) async {
    final canonical = canonicalCommunityNip05(claimed, baseUrl);
    if (canonical == null) return null;
    final local = canonical.substring(0, canonical.indexOf('@'));
    final bound = await _boundPubkey(local);
    return bound != null && bound == pubkey.toLowerCase() ? canonical : null;
  }

  /// The verified handle for [profile], or null.
  Future<String?> verifyProfile(ProfileData profile) =>
      verify(profile.pubkey, profile.claimedNip05);

  /// Verified handles keyed by lowercase pubkey; unverified claims are absent.
  Future<Map<String, String>> verifyProfiles(
    Iterable<ProfileData> profiles,
  ) async {
    final list = profiles.toList();
    final handles = await Future.wait(list.map(verifyProfile));
    return {
      for (var i = 0; i < list.length; i++)
        list[i].pubkey.toLowerCase(): ?handles[i],
    };
  }

  Future<String?> _boundPubkey(String local) {
    final cached = _byName[local];
    if (cached != null &&
        DateTime.now().difference(cached.fetchedAt) < cacheTtl) {
      return cached.pubkey;
    }
    late final Future<String?> lookup;
    // The cached lookup is shared by every later caller, so it must not be
    // bound to the zone of whichever caller happened to request it first.
    lookup = Zone.root.run(
      () => _fetchBoundPubkey(local).catchError((Object _) {
        // Failed lookups are not cached so the next render retries.
        if (identical(_byName[local]?.pubkey, lookup)) _byName.remove(local);
        return null;
      }),
    );
    _byName[local] = (pubkey: lookup, fetchedAt: DateTime.now());
    return lookup;
  }

  Future<String?> _fetchBoundPubkey(String local) async {
    final uri = Uri.parse(baseUrl)
        .resolve('/.well-known/nostr.json')
        .replace(queryParameters: {'name': local});
    final client = _httpClient ?? http.Client();
    try {
      final response = await client.get(uri).timeout(timeout);
      if (response.statusCode < 200 || response.statusCode >= 300) {
        throw http.ClientException('nostr.json ${response.statusCode}', uri);
      }
      final decoded = jsonDecode(response.body);
      if (decoded is! Map) return null;
      final names = decoded['names'];
      if (names is! Map) return null;
      final pubkey = names[local];
      return pubkey is String ? pubkey.trim().toLowerCase() : null;
    } finally {
      if (_httpClient == null) client.close();
    }
  }
}

/// Community-scoped [Nip05Verifier]; rebuilt (dropping its cache) whenever the
/// active relay changes.
final nip05VerifierProvider = Provider<Nip05Verifier>((ref) {
  final config = ref.watch(relayConfigProvider);
  return Nip05Verifier(baseUrl: config.baseUrl);
});
