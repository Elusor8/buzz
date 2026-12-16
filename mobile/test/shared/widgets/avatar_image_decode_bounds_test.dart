import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:buzz/shared/relay/nostr_models.dart';
import 'package:buzz/shared/widgets/avatar_image.dart';
import 'package:flutter/material.dart';
import 'package:flutter/painting.dart';
import 'package:flutter_test/flutter_test.dart';

/// Relay ingest rejects kind 0 content above this size. See
/// `MAX_EVENT_CONTENT_BYTES` in `crates/buzz-relay/src/handlers/ingest.rs`.
const _relayContentCap = 256 * 1024;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('inline profile avatars', () {
    testWidgets('png picture is not decoded at the attacker declared size', (
      tester,
    ) async {
      await _expectBoundedProfileDecode(
        tester,
        mimeType: 'image/png',
        encode: (edge) => _solidPng(edge, edge),
        smallerEdge: 2048,
        largerEdge: 4096,
      );
    });

    testWidgets(
      'animated gif picture is not decoded at the attacker declared size',
      (tester) async {
        final probe = _solidGif(width: 8, height: 8, frames: 2);
        final probeCodec = await ui.instantiateImageCodec(probe);
        expect(
          probeCodec.frameCount,
          greaterThan(1),
          reason: 'fixture must be a multi-frame GIF',
        );
        probeCodec.dispose();

        await _expectBoundedProfileDecode(
          tester,
          mimeType: 'image/gif',
          encode: (edge) => _solidGif(width: edge, height: edge, frames: 2),
          smallerEdge: 1024,
          largerEdge: 2048,
        );
      },
    );

    test('a phone-sized bitmap still fits in a kind 0 profile', () async {
      // Grayscale so each scanline fits in the deflate window. The decoded
      // bitmap is still width*height RGBA. 256*720000*4 is about 703 MiB,
      // and the kind 0 JSON stays under the relay content cap.
      const width = 256;
      const height = 720000;
      final bytes = _solidPng(width, height, channels: 1);
      final declared = await _declaredSize(bytes);
      expect(declared.width, width);
      expect(declared.height, height);
      final content = _profileContent('image/png', bytes);
      expect(content.length, lessThanOrEqualTo(_relayContentCap));
      expect(
        declared.width * declared.height * 4,
        greaterThan(512 * 1024 * 1024),
      );
    });
  });
}

Future<void> _expectBoundedProfileDecode(
  WidgetTester tester, {
  required String mimeType,
  required Uint8List Function(int edge) encode,
  required int smallerEdge,
  required int largerEdge,
}) async {
  final smallerBytes = encode(smallerEdge);
  final largerBytes = encode(largerEdge);
  final smallerDeclared = await _declaredSize(smallerBytes);
  final largerDeclared = await _declaredSize(largerBytes);
  expect(smallerDeclared.width, smallerEdge);
  expect(smallerDeclared.height, smallerEdge);
  expect(largerDeclared.width, largerEdge);
  expect(largerDeclared.height, largerEdge);

  for (final bytes in [smallerBytes, largerBytes]) {
    expect(
      _profileContent(mimeType, bytes).length,
      lessThanOrEqualTo(_relayContentCap),
    );
  }

  // Same widget path as the bombs, at a size that is safe to decode. This
  // pins the fixture and the image stream harness: a later refusal is the
  // avatar widget declining the oversized profile, not a broken codec.
  const probeEdge = 32;
  final probe = await _decodeAvatar(
    tester,
    _pictureFromProfile(mimeType, encode(probeEdge)),
  );
  expect(probe, isNotNull);
  expect(probe!.width, probeEdge);
  expect(probe.height, probeEdge);

  final smaller = await _decodeAvatar(
    tester,
    _pictureFromProfile(mimeType, smallerBytes),
  );
  final larger = await _decodeAvatar(
    tester,
    _pictureFromProfile(mimeType, largerBytes),
  );
  _expectBounded(smaller, larger, smallerEdge, largerEdge);
}

/// The picture string a kind 0 event yields through [ProfileData.fromEvent].
String _pictureFromProfile(String mimeType, Uint8List bytes) {
  final content = _profileContent(mimeType, bytes);
  final event = NostrEvent(
    id: 'ab' * 32,
    pubkey: 'cd' * 32,
    createdAt: 1_700_000_000,
    kind: 0,
    tags: const [],
    content: content,
    sig: 'ef' * 64,
  );
  final picture = ProfileData.fromEvent(event).avatarUrl;
  expect(picture, isNotNull);
  return picture!;
}

String _profileContent(String mimeType, Uint8List bytes) {
  return jsonEncode({
    'display_name': 'member',
    'picture': 'data:$mimeType;base64,${base64Encode(bytes)}',
  });
}

class _Bitmap {
  final int width;
  final int height;
  const _Bitmap(this.width, this.height);
}

/// Renders [picture] through [AvatarImage] and returns the bitmap the engine
/// actually produced. A refusal (fallback, decode error) returns null.
Future<_Bitmap?> _decodeAvatar(WidgetTester tester, String picture) async {
  await tester.pumpWidget(
    MaterialApp(
      home: Center(
        child: AvatarImage(
          imageUrl: picture,
          radius: 16,
          fallback: const Text('avatar-fallback'),
        ),
      ),
    ),
  );

  final images = find.byType(Image);
  if (images.evaluate().isEmpty) {
    await tester.pumpWidget(const SizedBox.shrink());
    return null;
  }

  final element = tester.element(images.first);
  final provider = (element.widget as Image).image;
  final stream = provider.resolve(createLocalImageConfiguration(element));
  final done = Completer<_Bitmap?>();
  late final ImageStreamListener listener;
  listener = ImageStreamListener(
    (info, _) {
      final bitmap = _Bitmap(info.image.width, info.image.height);
      info.dispose();
      stream.removeListener(listener);
      if (!done.isCompleted) done.complete(bitmap);
    },
    onError: (Object _, StackTrace? _) {
      stream.removeListener(listener);
      if (!done.isCompleted) done.complete(null);
    },
  );

  stream.addListener(listener);
  final deadline = DateTime.now().add(const Duration(seconds: 30));
  while (!done.isCompleted && DateTime.now().isBefore(deadline)) {
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 16)),
    );
    await tester.pump();
  }
  if (!done.isCompleted) {
    stream.removeListener(listener);
    fail('avatar image stream did not complete');
  }
  PaintingBinding.instance.imageCache.clear();
  PaintingBinding.instance.imageCache.clearLiveImages();
  await tester.pumpWidget(const SizedBox.shrink());
  return done.future;
}

void _expectBounded(
  _Bitmap? smaller,
  _Bitmap? larger,
  int smallerDeclared,
  int largerDeclared,
) {
  if (smaller == null && larger == null) return;

  if (smaller != null && larger != null) {
    expect(
      smaller.width,
      larger.width,
      reason:
          'Decoded avatar width tracked the crafted image '
          '($smallerDeclared -> ${smaller.width}, '
          '$largerDeclared -> ${larger.width}).',
    );
    expect(
      smaller.height,
      larger.height,
      reason:
          'Decoded avatar height tracked the crafted image '
          '($smallerDeclared -> ${smaller.height}, '
          '$largerDeclared -> ${larger.height}).',
    );
    expect(smaller.width, lessThan(largerDeclared));
    expect(larger.width, lessThan(largerDeclared));
    expect(smaller.height, lessThan(largerDeclared));
    expect(larger.height, lessThan(largerDeclared));
    return;
  }

  final decoded = smaller ?? larger!;
  final declared = smaller != null ? smallerDeclared : largerDeclared;
  expect(
    math.max(decoded.width, decoded.height),
    lessThan(declared),
    reason:
        'Avatar decoded a ${decoded.width}x${decoded.height} bitmap from a '
        '$declared px profile image.',
  );
}

Future<({int width, int height})> _declaredSize(Uint8List bytes) async {
  final buffer = await ui.ImmutableBuffer.fromUint8List(bytes);
  final descriptor = await ui.ImageDescriptor.encoded(buffer);
  final size = (width: descriptor.width, height: descriptor.height);
  descriptor.dispose();
  return size;
}

Uint8List _solidPng(int width, int height, {int channels = 3}) {
  final stride = 1 + width * channels;
  final batchRows = 128;
  final batch = Uint8List(stride * batchRows);
  final compressed = BytesBuilder();
  final sink = ZLibEncoder(
    level: 9,
  ).startChunkedConversion(ByteConversionSink.withCallback(compressed.add));
  var remaining = height;
  while (remaining > 0) {
    final rows = math.min(batchRows, remaining);
    sink.add(rows == batchRows ? batch : Uint8List(stride * rows));
    remaining -= rows;
  }
  sink.close();

  final ihdr = ByteData(13);
  ihdr.setUint32(0, width);
  ihdr.setUint32(4, height);
  ihdr.setUint8(8, 8);
  // 0 = grayscale, 2 = truecolor. Both decode to a full RGBA bitmap.
  ihdr.setUint8(9, channels == 1 ? 0 : 2);

  final out = BytesBuilder();
  out.add(const [137, 80, 78, 71, 13, 10, 26, 10]);
  _pngChunk(out, 'IHDR', ihdr.buffer.asUint8List());
  _pngChunk(out, 'IDAT', compressed.takeBytes());
  _pngChunk(out, 'IEND', Uint8List(0));
  return out.takeBytes();
}

void _pngChunk(BytesBuilder out, String type, Uint8List data) {
  final typeBytes = ascii.encode(type);
  final header = ByteData(4)..setUint32(0, data.length);
  out.add(header.buffer.asUint8List());
  out.add(typeBytes);
  out.add(data);
  final crcInput = BytesBuilder()
    ..add(typeBytes)
    ..add(data);
  final crc = ByteData(4)..setUint32(0, _crc32(crcInput.takeBytes()));
  out.add(crc.buffer.asUint8List());
}

int _crc32(List<int> data) {
  var crc = 0xffffffff;
  for (final byte in data) {
    crc = _crcTable[(crc ^ byte) & 0xff] ^ (crc >> 8);
  }
  return (crc ^ 0xffffffff) & 0xffffffff;
}

final List<int> _crcTable = List<int>.generate(256, (n) {
  var c = n;
  for (var k = 0; k < 8; k++) {
    c = (c & 1) != 0 ? 0xedb88320 ^ (c >> 1) : c >> 1;
  }
  return c;
});

/// Two-frame solid GIF. Both frames cover the logical screen so the decoder's
/// multi-frame path has to allocate that screen.
Uint8List _solidGif({
  required int width,
  required int height,
  required int frames,
}) {
  final pixels = width * height;
  final imageData = _lzwSolid(pixels, minCodeSize: 2);
  final out = BytesBuilder();
  out.add(ascii.encode('GIF89a'));
  out.add([width & 0xff, (width >> 8) & 0xff]);
  out.add([height & 0xff, (height >> 8) & 0xff]);
  out.add([0xF0, 0, 0]);
  out.add(const [0, 0, 0, 255, 255, 255]);
  for (var frame = 0; frame < frames; frame++) {
    out.add(const [0x21, 0xF9, 0x04, 0x00, 0x0A, 0x00, 0x00, 0x00]);
    out.add(const [0x2C]);
    out.add(const [0, 0, 0, 0]);
    out.add([width & 0xff, (width >> 8) & 0xff]);
    out.add([height & 0xff, (height >> 8) & 0xff]);
    out.add(const [0]);
    out.addByte(2);
    _gifSubBlocks(out, imageData);
  }
  out.addByte(0x3B);
  return out.takeBytes();
}

void _gifSubBlocks(BytesBuilder out, Uint8List data) {
  var offset = 0;
  while (offset < data.length) {
    final length = math.min(255, data.length - offset);
    out.addByte(length);
    out.add(data.sublist(offset, offset + length));
    offset += length;
  }
  out.addByte(0);
}

Uint8List _lzwSolid(int pixels, {required int minCodeSize}) {
  final clear = 1 << minCodeSize;
  final eoi = clear + 1;
  var codeSize = minCodeSize + 1;
  var nextCode = eoi + 1;
  final dictionary = <int, int>{};
  final writer = _BitWriter();
  writer.write(clear, codeSize);

  var prefix = 0;
  for (var i = 1; i < pixels; i++) {
    final key = (prefix << 8) | 0;
    final existing = dictionary[key];
    if (existing != null) {
      prefix = existing;
      continue;
    }
    writer.write(prefix, codeSize);
    if (nextCode < 4096) {
      dictionary[key] = nextCode;
      nextCode++;
      if (nextCode > (1 << codeSize) && codeSize < 12) {
        codeSize++;
      }
    } else {
      writer.write(clear, codeSize);
      dictionary.clear();
      codeSize = minCodeSize + 1;
      nextCode = eoi + 1;
    }
    prefix = 0;
  }
  writer.write(prefix, codeSize);
  writer.write(eoi, codeSize);
  return writer.toBytes();
}

class _BitWriter {
  int _accumulator = 0;
  int _bitCount = 0;
  final BytesBuilder _bytes = BytesBuilder();

  void write(int code, int width) {
    _accumulator |= code << _bitCount;
    _bitCount += width;
    while (_bitCount >= 8) {
      _bytes.addByte(_accumulator & 0xff);
      _accumulator >>= 8;
      _bitCount -= 8;
    }
  }

  Uint8List toBytes() {
    if (_bitCount > 0) {
      _bytes.addByte(_accumulator & 0xff);
    }
    return _bytes.takeBytes();
  }
}
