import 'dart:convert';
import 'dart:math' as math;
import 'dart:ui' as ui;

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter_svg/flutter_svg.dart';

import '../relay/relay.dart';

/// A circular avatar that supports both remote URLs and inline image data.
///
/// Flutter's [NetworkImage] only loads network URLs, while desktop browsers also
/// accept `data:image/*` sources directly. Agent emoji avatars are inline SVGs,
/// so mobile must decode those before rendering them.
class AvatarImage extends StatelessWidget {
  final String? imageUrl;
  final double radius;
  final Color? backgroundColor;
  final Widget fallback;

  const AvatarImage({
    super.key,
    required this.imageUrl,
    required this.radius,
    required this.fallback,
    this.backgroundColor,
  });

  @override
  Widget build(BuildContext context) {
    return CircleAvatar(
      radius: radius,
      backgroundColor: backgroundColor,
      child: ClipOval(
        child: SizedBox.square(
          dimension: radius * 2,
          child: AvatarImageContent(imageUrl: imageUrl, fallback: fallback),
        ),
      ),
    );
  }
}

/// Image content for avatar surfaces whose shape is supplied by their parent.
class AvatarImageContent extends StatefulWidget {
  final String? imageUrl;
  final Widget fallback;
  final BoxFit fit;

  const AvatarImageContent({
    super.key,
    required this.imageUrl,
    required this.fallback,
    this.fit = BoxFit.cover,
  });

  @override
  State<AvatarImageContent> createState() => _AvatarImageContentState();
}

class _AvatarImageContentState extends State<AvatarImageContent> {
  late _AvatarSource? _source = _AvatarSource.parse(widget.imageUrl);

  @override
  void didUpdateWidget(AvatarImageContent oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.imageUrl != oldWidget.imageUrl) {
      _source = _AvatarSource.parse(widget.imageUrl);
    }
  }

  @override
  Widget build(BuildContext context) {
    final centeredFallback = Center(child: widget.fallback);

    return switch (_source) {
      _EmojiAvatarSource(:final emoji, :final color) => ColoredBox(
        color: color,
        child: LayoutBuilder(
          builder: (_, constraints) => Center(
            child: Text(
              emoji,
              textScaler: TextScaler.noScaling,
              style: TextStyle(
                fontSize: constraints.biggest.shortestSide * 258 / 512,
                height: 1,
              ),
            ),
          ),
        ),
      ),
      _SvgAvatarSource(:final svg) => SvgPicture.string(
        svg,
        fit: widget.fit,
        placeholderBuilder: (_) => centeredFallback,
        errorBuilder: (_, _, _) => centeredFallback,
      ),
      _RasterDataAvatarSource(:final bytes) => LayoutBuilder(
        builder: (context, constraints) {
          final logicalEdge = constraints.biggest.shortestSide;
          final physicalEdge = logicalEdge.isFinite && logicalEdge > 0
              ? (logicalEdge * MediaQuery.devicePixelRatioOf(context)).ceil()
              : _maxInlineAvatarDecodeEdge;
          return Image(
            image: _BoundedInlineAvatarImage(
              bytes,
              decodeEdge: math.min(physicalEdge, _maxInlineAvatarDecodeEdge),
            ),
            fit: widget.fit,
            errorBuilder: (_, _, _) => centeredFallback,
          );
        },
      ),
      _NetworkAvatarSource(:final url) => MediaImage(
        url: url,
        fit: widget.fit,
        errorBuilder: (_, _, _) => centeredFallback,
      ),
      null => centeredFallback,
    };
  }
}

sealed class _AvatarSource {
  const _AvatarSource();

  static _AvatarSource? parse(String? value) {
    final url = value?.trim();
    if (url == null || url.isEmpty) return null;
    if (!url.startsWith('data:image/')) return _NetworkAvatarSource(url);

    try {
      final data = UriData.parse(url);
      if (data.mimeType == 'image/svg+xml') {
        final Uint8List bytes = data.contentAsBytes();
        final svg = utf8.decode(bytes);
        return _parseEmojiAvatar(svg) ?? _SvgAvatarSource(svg);
      }
      return _RasterDataAvatarSource(data.contentAsBytes());
    } on FormatException {
      return null;
    }
  }
}

_EmojiAvatarSource? _parseEmojiAvatar(String svg) {
  final colorValue = RegExp(
    r'<rect\b[^>]*\sfill="([^"]+)"',
  ).firstMatch(svg)?[1];
  final emojiValue = RegExp(r'<text\b[^>]*>(.*?)</text>').firstMatch(svg)?[1];
  if (colorValue == null || emojiValue == null) return null;

  final color = _parseHexColor(colorValue);
  if (color == null) return null;
  final emoji = emojiValue
      .replaceAll('&gt;', '>')
      .replaceAll('&lt;', '<')
      .replaceAll('&amp;', '&');
  return _EmojiAvatarSource(emoji, color);
}

Color? _parseHexColor(String value) {
  final hex = value.startsWith('#') ? value.substring(1) : value;
  if (!RegExp(r'^[0-9a-fA-F]{6}$').hasMatch(hex)) return null;
  final rgb = int.tryParse(hex, radix: 16);
  return rgb == null ? null : Color(0xFF000000 | rgb);
}

class _EmojiAvatarSource extends _AvatarSource {
  final String emoji;
  final Color color;
  const _EmojiAvatarSource(this.emoji, this.color);
}

class _SvgAvatarSource extends _AvatarSource {
  final String svg;
  const _SvgAvatarSource(this.svg);
}

class _RasterDataAvatarSource extends _AvatarSource {
  final Uint8List bytes;
  const _RasterDataAvatarSource(this.bytes);
}

/// Inline avatars come from other users' kind 0 profiles. Decoders (notably
/// PNG and multi-frame GIF) may allocate the full intrinsic bitmap before any
/// resize, so images that declare edges beyond this are refused from their
/// header alone.
const _maxInlineAvatarDeclaredEdge = 2048;

/// Upper bound on the decoded avatar bitmap edge, in physical pixels.
const _maxInlineAvatarDecodeEdge = 512;

class _BoundedInlineAvatarImage extends MemoryImage {
  final int decodeEdge;

  const _BoundedInlineAvatarImage(super.bytes, {required this.decodeEdge});

  @override
  Future<MemoryImage> obtainKey(ImageConfiguration configuration) =>
      SynchronousFuture<MemoryImage>(this);

  @override
  ImageStreamCompleter loadImage(
    MemoryImage key,
    ImageDecoderCallback decode,
  ) => MultiFrameImageStreamCompleter(codec: _loadCodec(this), scale: 1);

  static Future<ui.Codec> _loadCodec(_BoundedInlineAvatarImage key) async {
    final buffer = await ui.ImmutableBuffer.fromUint8List(key.bytes);
    try {
      final descriptor = await ui.ImageDescriptor.encoded(buffer);
      final width = descriptor.width;
      final height = descriptor.height;
      final longest = math.max(width, height);
      if (width <= 0 || height <= 0 || longest > _maxInlineAvatarDeclaredEdge) {
        throw StateError(
          'Inline avatar dimensions ${width}x$height exceed the '
          '$_maxInlineAvatarDeclaredEdge px limit',
        );
      }

      final edge = math.max(
        1,
        math.min(key.decodeEdge, _maxInlineAvatarDecodeEdge),
      );
      if (longest <= edge) return await descriptor.instantiateCodec();

      // The engine ignores target sizes for multi-frame images and allocates
      // every frame at the intrinsic size, so animated avatars must already
      // fit within the decode cap.
      final probe = await descriptor.instantiateCodec();
      final animated = probe.frameCount != 1;
      probe.dispose();
      if (animated && longest > _maxInlineAvatarDecodeEdge) {
        throw StateError(
          'Animated inline avatar dimensions ${width}x$height exceed the '
          '$_maxInlineAvatarDecodeEdge px limit',
        );
      }
      if (animated) return await descriptor.instantiateCodec();

      final scale = edge / longest;
      return await descriptor.instantiateCodec(
        targetWidth: math.max(1, (width * scale).round()),
        targetHeight: math.max(1, (height * scale).round()),
      );
    } finally {
      buffer.dispose();
    }
  }

  @override
  bool operator ==(Object other) =>
      other is _BoundedInlineAvatarImage &&
      identical(other.bytes, bytes) &&
      other.decodeEdge == decodeEdge;

  @override
  int get hashCode => Object.hash(identityHashCode(bytes), decodeEdge);
}

class _NetworkAvatarSource extends _AvatarSource {
  final String url;
  const _NetworkAvatarSource(this.url);
}
