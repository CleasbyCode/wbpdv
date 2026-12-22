#include "image.h"
#include "io_utils.h"

#include <algorithm>
#include <cstring>
#include <exception>
#include <format>
#include <limits>
#include <memory>
#include <span>
#include <stdexcept>
#include <webp/decode.h>
#include <webp/encode.h>

namespace {

constexpr auto VP8_TAG = std::to_array<Byte>({'V', 'P', '8', ' '});

// Owns a libwebp allocation. libwebp hands buffers back either as a return
// value or through a uint8_t** out-parameter; std::out_ptr adopts the latter.
struct WebPFreeDeleter {
  static void operator()(uint8_t *buffer) noexcept { WebPFree(buffer); }
};
using WebPBuffer = std::unique_ptr<uint8_t, WebPFreeDeleter>;

// The complete VP8 chunk (header, data and pad byte) of a WEBP file, or an
// empty span if there is none or the container is malformed. A final odd-size
// VP8 chunk missing its pad byte is not returned either: copied as-is it would
// misalign every chunk the output appends after it.
[[nodiscard]] std::span<const Byte>
findLossyVp8Chunk(std::span<const Byte> webp_data) {
  try {
    RiffChunkCursor cursor(parseRiffWebP(webp_data));
    std::span<const Byte> found;
    while (const auto chunk = cursor.next()) {
      if (found.empty() && std::ranges::equal(chunk->tag, VP8_TAG) &&
          chunk->whole.size() ==
              8 + chunk->data.size() + (chunk->data.size() & 1U)) {
        found = chunk->whole;
      }
    }
    return found;
  } catch (const std::exception &) {
    // Not a container we can reuse a chunk from: the caller re-encodes.
  }
  return {};
}

// WebPGetFeatures only parses enough of the stream to report its header, so a
// truncated VP8 payload passes the header checks. Force a full decode to prove
// the bitstream is intact. MODE_YUV is the VP8 decoder's native output, so this
// skips the YUV->RGBA conversion pass and holds ~1.5 bytes/pixel instead of 4
// (~60 MB rather than ~160 MB at the pixel cap) for pixels that are discarded.
// Only valid for lossy covers, which is the sole caller.
[[nodiscard]] bool decodesFullyAsYuv(std::span<const Byte> webp_data, int width,
                                     int height) {
  int decoded_width = 0;
  int decoded_height = 0;
  uint8_t *u_plane = nullptr;
  uint8_t *v_plane = nullptr;
  int luma_stride = 0;
  int uv_stride = 0;
  // WebPDecodeYUV allocates one block and returns its luma pointer; the chroma
  // planes point into that same block, so freeing the luma pointer frees all.
  const WebPBuffer luma(WebPDecodeYUV(
      webp_data.data(), webp_data.size(), &decoded_width, &decoded_height,
      &u_plane, &v_plane, &luma_stride, &uv_stride));
  return static_cast<bool>(luma) && decoded_width == width &&
         decoded_height == height;
}

// Validates the exact retained VP8 chunk inside a standalone RIFF/WEBP
// container. Validating an arbitrary full file is insufficient: libwebp can
// read bytes beyond a short declared VP8 chunk length, leaving the retained
// chunk truncated and undecodable once trailing bytes are discarded. When the
// input is already a single-chunk RIFF/WEBP container matching `vp8_chunk`
// exactly, validate it in place without copying.
[[nodiscard]] bool vp8ChunkDecodesFullyAsYuv(std::span<const Byte> original,
                                             std::span<const Byte> vp8_chunk,
                                             int width, int height) {
  if (vp8_chunk.size() > std::numeric_limits<std::uint32_t>::max() - 4) {
    return false;
  }
  const auto offset = static_cast<std::size_t>(vp8_chunk.data() - original.data());
  if (offset == 12 && original.size() == 12 + vp8_chunk.size() &&
      readLe32At(original, 4) == 4 + vp8_chunk.size()) {
    return decodesFullyAsYuv(original, width, height);
  }
  vBytes minimal(12 + vp8_chunk.size());
  static constexpr std::array<Byte, 12> HEADER{
      'R', 'I', 'F', 'F', 0, 0, 0, 0, 'W', 'E', 'B', 'P'};
  std::memcpy(minimal.data(), HEADER.data(), HEADER.size());
  writeLe32At(minimal, 4, static_cast<std::uint32_t>(4 + vp8_chunk.size()));
  std::memcpy(minimal.data() + 12, vp8_chunk.data(), vp8_chunk.size());
  return decodesFullyAsYuv(byteSpan(minimal), width, height);
}

[[nodiscard]] vBytes encodeRgbToVp8Chunk(const uint8_t *rgb, int w, int h,
                                         float quality, int method) {
  WebPConfig config;
  if (WebPConfigPreset(&config, WEBP_PRESET_DEFAULT, quality) == 0) {
    throw std::runtime_error(
        "Image File Error: Failed to initialize WEBP encoder configuration.");
  }
  config.method = method;
  config.thread_level = 1;
  if (WebPValidateConfig(&config) == 0) {
    throw std::runtime_error(
        "Image File Error: Invalid WEBP encoder configuration.");
  }

  WebPPicture picture;
  if (WebPPictureInit(&picture) == 0) {
    throw std::runtime_error(
        "Image File Error: Failed to initialize WEBP picture.");
  }
  struct PictureGuard {
    WebPPicture *pic;
    ~PictureGuard() { WebPPictureFree(pic); }
  } picture_guard{&picture};

  WebPMemoryWriter writer;
  WebPMemoryWriterInit(&writer);
  struct WriterGuard {
    WebPMemoryWriter *w;
    ~WriterGuard() { WebPMemoryWriterClear(w); }
  } writer_guard{&writer};

  picture.width = w;
  picture.height = h;
  picture.writer = WebPMemoryWrite;
  picture.custom_ptr = &writer;

  if (WebPPictureImportRGB(&picture, rgb, w * 3) == 0 ||
      WebPEncode(&config, &picture) == 0 || writer.size == 0 ||
      writer.mem == nullptr) {
    throw std::runtime_error(
        "Image File Error: Failed to re-encode WEBP image.");
  }
  const auto vp8 =
      findLossyVp8Chunk(std::span<const Byte>(writer.mem, writer.size));
  if (vp8.empty()) {
    throw std::runtime_error(
        "Image File Error: Re-encoded WEBP image has an invalid VP8 payload.");
  }
  return vBytes(vp8.begin(), vp8.end());
}

void reEncodeAsLossy(vBytes &image_vec, const uint8_t *rgb, int w, int h,
                     float quality, std::size_t target_max_vp8_bytes) {
  // Local contract guard: dimensions arrive from a decoded image that already
  // passed the upstream pixel cap, so this only trips on a programming error.
  // It rejects non-positive dimensions and keeps the stride computation below
  // from overflowing int before either reaches the encoder.
  if (w <= 0 || h <= 0 || w > std::numeric_limits<int>::max() / 3) {
    throw std::runtime_error(
        "Image File Error: Unsafe WEBP dimensions for re-encoding.");
  }
  // Method 2 with multithreading cuts lossless-to-lossy re-encoding time by
  // more than half on large covers while preserving quality-75 VP8 output.
  // If a tight platform budget (Bluesky) is exceeded, retry at method 4 using
  // the already-decoded RGB pixels to recover capacity for borderline covers.
  vBytes encoded = encodeRgbToVp8Chunk(rgb, w, h, quality, /*method=*/2);
  if (target_max_vp8_bytes > 0 && encoded.size() > target_max_vp8_bytes) {
    vBytes compact = encodeRgbToVp8Chunk(rgb, w, h, quality, /*method=*/4);
    if (compact.size() < encoded.size()) {
      encoded = std::move(compact);
    }
  }
  image_vec = std::move(encoded);
}
[[nodiscard]] WebPBitstreamFeatures
validateImageFeatures(std::span<const Byte> image_data) {
  WebPBitstreamFeatures features{};
  const VP8StatusCode feature_status =
      WebPGetFeatures(image_data.data(), image_data.size(), &features);
  if (feature_status != VP8_STATUS_OK) {
    throw std::runtime_error("Error: Not a valid WEBP image.");
  }
  if (features.width <= 0 || features.height <= 0) {
    throw std::runtime_error("Image File Error: Invalid WEBP dimensions.");
  }
  const std::uint64_t pixel_count = static_cast<std::uint64_t>(features.width) *
                                    static_cast<std::uint64_t>(features.height);
  if (pixel_count > MAX_COVER_IMAGE_PIXELS) {
    throw std::runtime_error(
        "Image File Error: Cover image dimensions exceed safe decode limits.");
  }
  if (features.has_animation != 0) {
    throw std::runtime_error(
        "Image File Error: WEBP animation image files not supported.");
  }
  return features;
}

} // namespace

ImageInfo validateImageHeader(std::span<const Byte> image_data) {
  const WebPBitstreamFeatures features = validateImageFeatures(image_data);
  return {features.width, features.height};
}

ImageInfo validateAndPrepareImage(vBytes &image_vec,
                                  std::size_t target_max_vp8_bytes) {
  const WebPBitstreamFeatures features =
      validateImageFeatures(byteSpan(image_vec));

  if (features.format == 1 && features.has_alpha == 0) {
    // Reuse the original VP8 payload when it already matches the output format.
    // Nothing here needs pixels, only proof that the retained VP8 chunk decodes
    // on its own, so validate it in YUV and never allocate the RGBA image.
    if (const auto vp8 = findLossyVp8Chunk(byteSpan(image_vec)); !vp8.empty()) {
      if (!vp8ChunkDecodesFullyAsYuv(byteSpan(image_vec), vp8, features.width,
                                     features.height)) {
        throw std::runtime_error(
            "Image File Error: Failed to fully decode WEBP image.");
      }
      const auto offset = static_cast<std::size_t>(vp8.data() - image_vec.data());
      const std::size_t length = vp8.size();
      std::memmove(image_vec.data(), image_vec.data() + offset, length);
      image_vec.resize(length);
      return {features.width, features.height};
    }
  }

  // Lossless, alpha, or non-VP8 covers are re-encoded so the embedded output
  // stays a simple lossy VP8 bitstream accepted by target platforms. This path
  // needs the actual pixels, and decoding them is also the full-decode
  // integrity check for these covers. The output keeps only the VP8 chunk, so
  // any alpha would be dropped anyway: decode straight to RGB (a quarter less
  // memory than RGBA) and spare the encoder an alpha plane.
  int decoded_width = 0;
  int decoded_height = 0;
  const WebPBuffer rgb(WebPDecodeRGB(image_vec.data(), image_vec.size(),
                                     &decoded_width, &decoded_height));
  if (!rgb || decoded_width != features.width ||
      decoded_height != features.height) {
    throw std::runtime_error(
        "Image File Error: Failed to fully decode WEBP image.");
  }
  constexpr float ENCODE_QUALITY = 75.0f;
  reEncodeAsLossy(image_vec, rgb.get(), decoded_width, decoded_height,
                  ENCODE_QUALITY, target_max_vp8_bytes);
  return {features.width, features.height};
}
