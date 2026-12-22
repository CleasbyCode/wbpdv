#include "conceal.h"
#include "base64.h"
#include "compression.h"
#include "encryption.h"
#include "image.h"
#include "io_utils.h"
#include "pin_codec.h"
#include "profile_template.h"

#include <algorithm>
#include <csignal>
#include <cstdio>
#include <format>
#include <limits>
#include <print>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>

#include <unistd.h>

namespace {

constexpr std::size_t FILENAME_MAX_LEN = 20;
constexpr std::size_t MASTODON_UPLOAD_SIZE = 16uz * 1024 * 1024;
constexpr std::size_t TUMBLR_UPLOAD_SIZE = 9uz * 1024 * 1024;
constexpr std::size_t STREAMING_INCOMPRESSIBLE_THRESHOLD = 16uz * 1024 * 1024;
constexpr std::string_view OUTPUT_OVERFLOW_ERROR =
    "File Size Error: Output file size overflow.";
constexpr std::string_view XMP_OVERFLOW_ERROR =
    "File Size Error: XMP chunk payload exceeds size limits.";

constexpr std::string_view XMP_HEADER =
    "<?xpacket begin=\"\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>\n"
    "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\" x:xmptk=\"Go XMP SDK 1.0\">"
    "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">"
    "<rdf:Description xmlns:dc=\"http://purl.org/dc/elements/1.1/\" "
    "rdf:about=\"\">"
    "<dc:creator><rdf:Seq><rdf:li>";
constexpr std::string_view XMP_FOOTER =
    "</rdf:li></rdf:Seq></dc:creator></rdf:Description></rdf:RDF></"
    "x:xmpmeta>\n"
    "<?xpacket end=\"w\"?>";

} // namespace

std::size_t checkedStandardOutputSize(std::size_t profile_size,
                                      bool iccp_needs_padding,
                                      std::size_t image_size) {
  const std::size_t output_size =
      checkedSum(OUTPUT_OVERFLOW_ERROR, profile_size,
                 iccp_needs_padding ? 1U : 0U, image_size);
  if (output_size > MAX_PROGRAM_FILE_SIZE) {
    throw std::runtime_error(
        "File Size Error: Final output exceeds maximum size limit of 1GB.");
  }
  return output_size;
}

namespace {

[[nodiscard]] bool standardCompressedSizeFits(std::size_t compressed_size,
                                              std::size_t filename_size,
                                              std::size_t image_size) {
  const std::size_t profile_size = checkedAddSize(
      WEBP_PROFILE_TEMPLATE.size(),
      encryptedPayloadSize(compressed_size, filename_size),
      OUTPUT_OVERFLOW_ERROR);
  const std::size_t iccp_data_size = profile_size - ICCP_PAYLOAD_FILE_OFFSET;
  if (iccp_data_size > std::numeric_limits<std::uint32_t>::max()) {
    return false;
  }
  const std::size_t output_size = checkedSum(
      OUTPUT_OVERFLOW_ERROR, profile_size, (iccp_data_size & 1U) != 0 ? 1U : 0U,
      image_size);
  return output_size <= MAX_PROGRAM_FILE_SIZE;
}

} // namespace

std::size_t maxStandardCompressedSize(std::size_t image_size,
                                      std::size_t filename_size) {
  if (!standardCompressedSizeFits(0, filename_size, image_size)) {
    throw std::runtime_error(
        "File Size Error: Final output exceeds maximum size limit of 1GB.");
  }
  std::size_t low = 0;
  std::size_t high = MAX_PROGRAM_FILE_SIZE;
  while (low < high) {
    const std::size_t mid = low + ((high - low + 1) / 2);
    if (standardCompressedSizeFits(mid, filename_size, image_size)) {
      low = mid;
    } else {
      high = mid - 1;
    }
  }
  return low;
}

std::size_t exactBlueskyOutputSize(std::size_t image_size,
                                   std::size_t compressed_size,
                                   std::size_t filename_size) {
  const std::size_t encrypted_size =
      encryptedPayloadSize(compressed_size, filename_size);
  const std::size_t exif_encrypted =
      std::min(encrypted_size, MAX_EXIF_ENCRYPTED_DATA);
  const std::size_t exif_profile_size = checkedAddSize(
      WEBP_BLUESKY_EXIF_TEMPLATE.size(), exif_encrypted, OUTPUT_OVERFLOW_ERROR);
  const std::size_t exif_data_size =
      exif_profile_size - BLUESKY_EXIF_FIXED_PREFIX;
  const std::size_t exif_pad = exif_data_size & 1U;

  std::size_t xmp_total = 0;
  if (encrypted_size > MAX_EXIF_ENCRYPTED_DATA) {
    const std::size_t overflow_size = encrypted_size - MAX_EXIF_ENCRYPTED_DATA;
    const std::size_t xmp_payload_size = checkedSum(
        XMP_OVERFLOW_ERROR, XMP_HEADER.size(),
        base64EncodedSize(overflow_size, XMP_OVERFLOW_ERROR),
        XMP_FOOTER.size());
    xmp_total = checkedSum(OUTPUT_OVERFLOW_ERROR, 8, xmp_payload_size,
                           xmp_payload_size & 1U);
  }
  return checkedSum(OUTPUT_OVERFLOW_ERROR, image_size, exif_profile_size,
                    exif_pad, xmp_total);
}

namespace {

void appendSv(vBytes &out, std::string_view text) {
  appendBytes(out,
              std::span<const Byte>(reinterpret_cast<const Byte *>(text.data()),
                                    text.size()),
              OUTPUT_OVERFLOW_ERROR);
}

void appendRiffPadding(vBytes &out, std::size_t payload_size) {
  if ((payload_size & 1U) != 0) {
    out.push_back(0x00);
  }
}

[[nodiscard]] std::uint32_t checkedU32(std::size_t value,
                                       std::string_view error) {
  if (value >
      static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max())) {
    throw std::runtime_error(std::string(error));
  }
  return static_cast<std::uint32_t>(value);
}

void setProfileDimensions(vBytes &profile_vec, int width, int height) {
  writeLe24At(profile_vec, VP8X_CANVAS_WIDTH_MINUS_ONE_OFFSET,
              static_cast<std::uint32_t>(width - 1));
  writeLe24At(profile_vec, VP8X_CANVAS_HEIGHT_MINUS_ONE_OFFSET,
              static_cast<std::uint32_t>(height - 1));
}

void appendXmpChunk(vBytes &out, std::span<const Byte> overflow_data) {
  const std::size_t chunk_start = out.size();
  const std::size_t payload_size = checkedSum(
      XMP_OVERFLOW_ERROR, XMP_HEADER.size(),
      base64EncodedSize(overflow_data.size(), XMP_OVERFLOW_ERROR),
      XMP_FOOTER.size());
  const std::uint32_t payload_size_u32 = checkedU32(
      payload_size, "File Size Error: XMP chunk payload exceeds 4GB limit.");
  static constexpr std::array<Byte, 8> HEADER{'X', 'M', 'P', ' ', 0, 0, 0, 0};
  appendBytes(out, HEADER, OUTPUT_OVERFLOW_ERROR);
  appendSv(out, XMP_HEADER);
  binaryToBase64(overflow_data, out);
  appendSv(out, XMP_FOOTER);
  if (out.size() - chunk_start - 8 != payload_size) {
    throw std::runtime_error("Internal Error: XMP chunk size mismatch.");
  }
  writeLe32At(out, chunk_start + 4, payload_size_u32);
  appendRiffPadding(out, payload_size);
}

void finalizeRiffSize(vBytes &data) {
  if (data.size() < 8 ||
      data.size() - 8 > std::numeric_limits<std::uint32_t>::max()) {
    throw std::runtime_error(
        "File Size Error: Output file too large for WEBP format.");
  }
  writeLe32At(data, 0x04, static_cast<std::uint32_t>(data.size() - 8));
}

constexpr const char *KEY_DELIVERY_ERROR =
    "Output Error: Failed to deliver the recovery KEY. No output image was "
    "saved, as it could not be recovered without its KEY.";

// stdio error flags are sticky, so this also catches a failed earlier print.
void flushStdoutOrThrow(std::string_view error_message) {
  if (std::fflush(stdout) != 0 || std::ferror(stdout) != 0) {
    throw std::runtime_error(std::string(error_message));
  }
}

void deliverRecoveryKey(std::size_t output_size, const RecoveryPin &pin,
                        bool is_bluesky) {
  std::println("\nPlatform compatibility for output image:-\n");

  if (is_bluesky) {
    std::println(" ✓ Bluesky. (Only share this \"file-embedded\" WEBP image on "
                 "Bluesky).");
  } else {
    if (output_size <= MASTODON_UPLOAD_SIZE) {
      std::println(" ✓ Mastodon");
    }
    if (output_size <= TUMBLR_UPLOAD_SIZE) {
      std::println(" ✓ Tumblr");
    }
  }

  // The KEY goes straight to stdout's fd from a wiped stack array: through
  // stdio it would be copied into stdout's buffer, which is never wiped.
  KeyDisplay key_text{};
  struct WipeKeyText {
    KeyDisplay &text;
    ~WipeKeyText() { sodium_memzero(text.data(), text.size()); }
  } wipe_key_text{key_text};
  encodeKeyDisplay(pin, key_text);
  const std::span<const Byte> key_bytes(
      reinterpret_cast<const Byte *>(key_text.data()), key_text.size());

  std::print("\nRecovery KEY: [***");
  flushStdoutOrThrow(KEY_DELIVERY_ERROR);
  try {
    writeAllToFd(STDOUT_FILENO, key_bytes);
  } catch (const std::exception &) {
    throw std::runtime_error(KEY_DELIVERY_ERROR);
  }

  std::println("***]\n\nImportant: Keep your KEY safe, so that you can "
               "extract the hidden file.");
  flushStdoutOrThrow(KEY_DELIVERY_ERROR);
}

void publishAndFinishOutput(OutputFile &output_file, std::size_t output_size,
                            const RecoveryPin &pin, bool is_bluesky) {
  syncFdOrThrow(output_file.fd(), "Write Error: Failed to sync output file: ");

  // Deliver and flush the KEY while the file is still unpublished (unnamed
  // O_TMPFILE where supported, or a private staging directory). If delivery
  // fails, OutputFile discards the unpublished file on unwind without ever
  // needing to unlink a publicly visible pathname.
  SigpipeIgnoreGuard sigpipe_guard(KEY_DELIVERY_ERROR);
  deliverRecoveryKey(output_size, pin, is_bluesky);

  const fs::path saved_path = output_file.publishUnique("wbpdv_", ".webp");
  std::println("\nSaved \"file-embedded\" WEBP image: {} ({} bytes).\n\n"
               "Complete!\n",
               saved_path.string(), output_size);
  flushStdoutOrThrow(std::format(
      "Output Error: Saved output image \"{}\" ({} bytes), but failed to write "
      "completion output.",
      saved_path.string(), output_size));
}

void writeOutputFile(std::span<const Byte> data, const RecoveryPin &pin,
                     bool is_bluesky) {
  OutputFile output_file = OutputFile::create(SHARED_FILE_MODE);
  writeAllToFd(output_file.fd(), data);
  publishAndFinishOutput(output_file, data.size(), pin, is_bluesky);
}

void validateDataFilename(const fs::path &data_file_path,
                          const std::string &data_filename) {
  if (const char *problem = embeddedFilenameProblem(data_file_path.filename())) {
    throw std::runtime_error(std::format(
        "Data File Error: Embedded filename \"{}\" is unsafe: {}.",
        sanitizeForDiagnostic(data_filename), problem));
  }
  // Count characters, not bytes: the name is valid UTF-8 by now, so every
  // byte that is not a continuation byte starts one character.
  if (std::ranges::count_if(data_filename, [](unsigned char c) {
        return (c & 0xC0U) != 0x80U;
      }) > static_cast<std::ptrdiff_t>(FILENAME_MAX_LEN)) {
    throw std::runtime_error(
        "Data File Error: For compatibility requirements, length of data "
        "filename must not exceed 20 characters.");
  }
}

// Minimum RIFF VP8 chunk size (8-byte chunk header alone; any valid VP8
// bitstream is strictly larger). Used to reject impossible Bluesky payloads
// before decoding or re-encoding the cover image.
constexpr std::size_t MIN_VP8_CHUNK_BYTES = 8;

[[nodiscard]] std::runtime_error blueskyLimitError(std::size_t output_size) {
  return std::runtime_error(
      "File Size Error: Output file (" + std::to_string(output_size) +
      " bytes) exceeds the Bluesky upload limit of 2,000,000 bytes (~1.9MB). "
      "Try a smaller cover image or reduce the size of the payload (hidden "
      "data file).");
}

void concealBluesky(vBytes &image_vec, vBytes &data_vec,
                    const std::string &data_filename, int width, int height,
                    std::size_t expected_output_size) {
  vBytes profile_vec;
  const std::size_t full_profile_size = checkedAddSize(
      WEBP_BLUESKY_EXIF_TEMPLATE.size(),
      encryptedPayloadSize(data_vec.size(), data_filename.size()),
      OUTPUT_OVERFLOW_ERROR);
  profile_vec.reserve(full_profile_size);
  profile_vec.assign(WEBP_BLUESKY_EXIF_TEMPLATE.begin(),
                     WEBP_BLUESKY_EXIF_TEMPLATE.end());
  setProfileDimensions(profile_vec, width, height);
  RecoveryPin pin;
  encryptDataFile(pin, profile_vec, data_vec, data_filename,
                  BLUESKY_EMBED_OFFSETS);

  const std::size_t encrypted_size =
      profile_vec.size() - BLUESKY_EMBED_OFFSETS.encrypted_file;
  const bool has_xmp = encrypted_size > MAX_EXIF_ENCRYPTED_DATA;
  const std::size_t exif_end =
      has_xmp ? BLUESKY_EMBED_OFFSETS.encrypted_file + MAX_EXIF_ENCRYPTED_DATA
              : profile_vec.size();
  if (has_xmp) {
    profile_vec[VP8X_FLAGS_OFFSET] = VP8X_FLAGS_EXIF_AND_XMP;
  }

  const std::size_t exif_data_size = exif_end - BLUESKY_EXIF_FIXED_PREFIX;
  writeLe32At(
      profile_vec, BLUESKY_EXIF_CHUNK_SIZE_OFFSET,
      checkedU32(exif_data_size,
                 "File Size Error: EXIF chunk data exceeds 4GB limit."));
  writeBe32At(
      profile_vec, BLUESKY_ARTIST_COUNT_OFFSET,
      checkedU32(exif_end - BLUESKY_ARTIST_DATA_START,
                 "File Size Error: Artist IFD count exceeds 4GB limit."));

  vBytes output_vec;
  output_vec.reserve(expected_output_size);
  appendBytes(output_vec,
              std::span<const Byte>(profile_vec.data(), VP8X_CHUNK_END),
              OUTPUT_OVERFLOW_ERROR);
  appendBytes(output_vec, byteSpan(image_vec), OUTPUT_OVERFLOW_ERROR);
  appendBytes(output_vec,
              std::span<const Byte>(profile_vec.data() + VP8X_CHUNK_END,
                                    exif_end - VP8X_CHUNK_END),
              OUTPUT_OVERFLOW_ERROR);
  appendRiffPadding(output_vec, exif_data_size);
  if (has_xmp) {
    appendXmpChunk(output_vec, byteSpan(profile_vec).subspan(exif_end));
  }
  vBytes{}.swap(profile_vec);

  finalizeRiffSize(output_vec);
  if (output_vec.size() != expected_output_size) {
    throw std::runtime_error("Internal Error: Bluesky output size mismatch.");
  }
  writeOutputFile(byteSpan(output_vec), pin, true);
}

void concealStandardStreaming(const vBytes &image_vec,
                              OpenedInputFile &input_file,
                              const fs::path &data_file_path,
                              const std::string &data_filename, int width,
                              int height, std::size_t max_compressed_size,
                              bool store_only) {
  OutputFile output_file = OutputFile::create(SHARED_FILE_MODE);
  vBytes header_template(WEBP_PROFILE_TEMPLATE.begin(),
                         WEBP_PROFILE_TEMPLATE.end());
  setProfileDimensions(header_template, width, height);

  RecoveryPin pin;
  StreamingEncryptor encryptor(pin, data_filename, header_template,
                               WEBP_EMBED_OFFSETS, output_file.fd());
  auto sink = [&](std::span<const Byte> chunk) { encryptor.write(chunk); };
  if (store_only) {
    streamStoredZlibFromFile(input_file, data_file_path, max_compressed_size,
                             sink);
  } else {
    streamDeflateZlibFromFile(input_file, data_file_path, max_compressed_size,
                              sink);
  }
  const std::size_t profile_size = encryptor.finish();
  const std::size_t iccp_data_size = profile_size - ICCP_PAYLOAD_FILE_OFFSET;
  const std::uint32_t iccp_data_size_u32 = checkedU32(
      iccp_data_size, "File Size Error: ICCP chunk data exceeds 4GB limit.");
  const bool needs_pad = (iccp_data_size & 1U) != 0;
  const std::size_t final_output_size =
      checkedStandardOutputSize(profile_size, needs_pad, image_vec.size());
  if (final_output_size < 8 ||
      final_output_size - 8 > std::numeric_limits<std::uint32_t>::max()) {
    throw std::runtime_error(
        "File Size Error: Output file too large for WEBP format.");
  }

  if (needs_pad) {
    const Byte zero = 0x00;
    writeAllToFd(output_file.fd(), std::span<const Byte>(&zero, 1));
  }
  writeAllToFd(output_file.fd(), byteSpan(image_vec));

  // Patch the RIFF total size and ICCP chunk/profile sizes in place.
  const auto riff_size_u32 = static_cast<std::uint32_t>(final_output_size - 8);
  std::array<Byte, 4> riff_le{};
  std::array<Byte, 8> iccp_sizes{};
  writeLe32At(riff_le, 0, riff_size_u32);
  writeLe32At(iccp_sizes, 0, iccp_data_size_u32);
  writeBe32At(iccp_sizes, 4, iccp_data_size_u32);
  static_assert(ICCP_RIFF_CHUNK_SIZE_OFFSET + 4 == ICCP_PROFILE_SIZE_OFFSET);
  pwriteAllToFd(output_file.fd(), riff_le, 0x04);
  pwriteAllToFd(output_file.fd(), iccp_sizes,
                static_cast<off_t>(ICCP_RIFF_CHUNK_SIZE_OFFSET));

  publishAndFinishOutput(output_file, final_output_size, pin, false);
}

void concealStandard(vBytes &image_vec, vBytes &data_vec,
                     const std::string &data_filename, int width, int height) {
  // The ciphertext size is fully determined by the payload and filename
  // lengths, so size the whole output up front and reserve it once. Reserving
  // only after encryption would reallocate and copy up to ~1 GiB of
  // ciphertext, with both copies alive at the peak.
  const std::size_t profile_size =
      checkedAddSize(WEBP_PROFILE_TEMPLATE.size(),
                     encryptedPayloadSize(data_vec.size(), data_filename.size()),
                     OUTPUT_OVERFLOW_ERROR);
  const std::size_t iccp_data_size = profile_size - ICCP_PAYLOAD_FILE_OFFSET;
  const std::uint32_t iccp_data_size_u32 = checkedU32(
      iccp_data_size, "File Size Error: ICCP chunk data exceeds 4GB limit.");
  const std::size_t final_output_size = checkedStandardOutputSize(
      profile_size, (iccp_data_size & 1U) != 0, image_vec.size());

  vBytes profile_vec;
  profile_vec.reserve(final_output_size);
  profile_vec.assign(WEBP_PROFILE_TEMPLATE.begin(),
                     WEBP_PROFILE_TEMPLATE.end());
  setProfileDimensions(profile_vec, width, height);
  RecoveryPin pin;
  encryptDataFile(pin, profile_vec, data_vec, data_filename,
                  WEBP_EMBED_OFFSETS);
  if (profile_vec.size() != profile_size) {
    throw std::runtime_error("Internal Error: Encrypted profile size mismatch.");
  }

  writeLe32At(profile_vec, ICCP_RIFF_CHUNK_SIZE_OFFSET, iccp_data_size_u32);
  writeBe32At(profile_vec, ICCP_PROFILE_SIZE_OFFSET, iccp_data_size_u32);
  appendRiffPadding(profile_vec, iccp_data_size);
  appendBytes(profile_vec, byteSpan(image_vec), OUTPUT_OVERFLOW_ERROR);
  finalizeRiffSize(profile_vec);
  if (profile_vec.size() != final_output_size) {
    throw std::runtime_error("Internal Error: Standard output size mismatch.");
  }
  writeOutputFile(byteSpan(profile_vec), pin, false);
}

} // namespace

void concealData(vBytes &image_vec, Option option,
                 const fs::path &data_file_path) {
  const bool is_bluesky = (option == Option::Bluesky);
  const std::string data_filename = data_file_path.filename().string();
  validateDataFilename(data_file_path, data_filename);

  if (is_bluesky) {
    // Reject invalid, animated, or oversized-dimension covers immediately
    // before reading or compressing the payload. Full decode/re-encoding waits
    // until the exact Bluesky metadata budget is known.
    (void)validateImageHeader(byteSpan(image_vec));

    OpenedInputFile input_file =
        OpenedInputFile::open(data_file_path, FileTypeCheck::data_file);
    vBytes data_vec = input_file.readAll(data_file_path);
    SensitiveBytesGuard data_guard(data_vec);
    zlibDeflate(data_vec, MAX_BLUESKY_UPLOAD_SIZE, /*allow_store_only=*/false);

    // Know the exact Bluesky metadata + encrypted payload size before
    // decoding/re-encoding the cover. Reject impossible payloads immediately
    // so large lossless covers are not decoded/re-encoded for doomed inputs;
    // otherwise pass the exact remaining VP8 budget so method 2 can retry at
    // method 4 for borderline covers.
    const std::size_t metadata_bytes = exactBlueskyOutputSize(
        0, data_vec.size(), data_filename.size());
    const std::size_t min_output_bytes =
        checkedAddSize(metadata_bytes, MIN_VP8_CHUNK_BYTES,
                       OUTPUT_OVERFLOW_ERROR);
    if (min_output_bytes > MAX_BLUESKY_UPLOAD_SIZE) {
      throw blueskyLimitError(min_output_bytes);
    }
    const std::size_t target_max_vp8 = MAX_BLUESKY_UPLOAD_SIZE - metadata_bytes;
    const auto [width, height] =
        validateAndPrepareImage(image_vec, target_max_vp8);
    const std::size_t exact_out = exactBlueskyOutputSize(
        image_vec.size(), data_vec.size(), data_filename.size());
    if (exact_out > MAX_BLUESKY_UPLOAD_SIZE) {
      throw blueskyLimitError(exact_out);
    }
    concealBluesky(image_vec, data_vec, data_filename, width, height,
                   exact_out);
    return;
  }

  const auto [width, height] = validateAndPrepareImage(image_vec);

  OpenedInputFile input_file =
      OpenedInputFile::open(data_file_path, FileTypeCheck::data_file);

  const std::size_t max_compressed_size =
      maxStandardCompressedSize(image_vec.size(), data_filename.size());

  // Large standard-mode payloads stream directly from the opened file into
  // the unpublished output file (~68 MiB peak RSS even near 1 GiB). Mid-sized
  // compressible inputs (<= 512 MiB) stay on the whole-buffer libdeflate path
  // for its 34-47% compression speedup, skipping a second sampling pass.
  bool allow_store_only = true;
  if (input_file.size() >= STREAMING_INCOMPRESSIBLE_THRESHOLD) {
    const bool store_only =
        storedZlibFits(input_file.size(), max_compressed_size) &&
        looksIncompressibleFd(input_file.fd(), input_file.size());
    if (store_only || input_file.size() > LIBDEFLATE_WHOLE_BUFFER_LIMIT) {
      concealStandardStreaming(image_vec, input_file, data_file_path,
                               data_filename, width, height,
                               max_compressed_size, store_only);
      return;
    }
    allow_store_only = false;
  }

  vBytes data_vec = input_file.readAll(data_file_path);
  // data_vec holds the secret in the clear (and, after zlibDeflate, compressed
  // in the clear) until encryptDataFile consumes and wipes it. Guard the whole
  // span so every error path scrubs those bytes before freeing them.
  SensitiveBytesGuard data_guard(data_vec);
  zlibDeflate(data_vec, max_compressed_size, allow_store_only);

  concealStandard(image_vec, data_vec, data_filename, width, height);
}
