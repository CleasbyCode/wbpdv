#include "recover.h"
#include "base64.h"
#include "compression.h"
#include "encryption.h"
#include "io_utils.h"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <format>
#include <optional>
#include <print>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

std::size_t checkedBlueskyProfileSize(std::size_t exif_artist_size,
                                      std::size_t xmp_overflow_size) {
  const std::size_t profile_size = checkedAddSize(
      exif_artist_size, xmp_overflow_size,
      "File Recovery Error: Embedded Bluesky metadata size overflow.");
  if (profile_size > MAX_BLUESKY_UPLOAD_SIZE) {
    throw std::runtime_error(
        "File Recovery Error: Embedded Bluesky metadata exceeds the upload "
        "size limit.");
  }
  return profile_size;
}

fs::path recoveryCollisionCandidate(const fs::path &candidate,
                                    std::size_t index) {
  const std::string filename = candidate.filename().string();
  // Split at the first interior '.' so every part of a multi-part extension
  // stays attached: "archive.tar.gz" -> "archive_1.tar.gz", not the
  // "archive.tar_1.gz" that splitting on the final '.' would produce. The
  // search starts at 1 because a leading '.' is a hidden-file marker rather
  // than a suffix separator (and is rejected upstream anyway).
  const std::size_t suffix_start = filename.find('.', 1);
  std::string_view stem(filename);
  std::string_view extension;
  if (suffix_start != std::string::npos) {
    stem = std::string_view(filename).substr(0, suffix_start);
    extension = std::string_view(filename).substr(suffix_start);
  }
  if (stem.empty()) {
    stem = "recovered";
  }
  // Keep the candidate within NAME_MAX. Embedded names may already be up to
  // 255 bytes, and renameat2 would otherwise fail with ENAMETOOLONG instead of
  // reporting a collision. Shorten the stem (on a UTF-8 code point boundary);
  // if the extension alone leaves no room, fold it into the stem.
  constexpr std::size_t NAME_MAX_BYTES = 255;
  const std::string suffix = std::format("_{}", index);
  if (suffix.size() + extension.size() >= NAME_MAX_BYTES) {
    stem = filename;
    extension = {};
  }
  const std::size_t stem_budget =
      NAME_MAX_BYTES - suffix.size() - extension.size();
  if (stem.size() > stem_budget) {
    std::size_t cut = stem_budget;
    while (cut > 0 &&
           (static_cast<unsigned char>(stem[cut]) & 0xC0U) == 0x80U) {
      --cut;
    }
    stem = cut == 0 ? std::string_view("recovered").substr(0, stem_budget)
                    : stem.substr(0, cut);
  }
  return fs::path(std::format("{}{}{}", stem, suffix, extension));
}

namespace {

constexpr const char *CORRUPT_EXIF_ERROR =
    "File Recovery Error: Embedded EXIF data is corrupt.";

constexpr auto EXIF_CHUNK_TAG = std::to_array<Byte>({'E', 'X', 'I', 'F'});

struct RiffChunkSet {
  std::optional<std::span<const Byte>> iccp;
  std::optional<std::span<const Byte>> exif;
  std::optional<std::span<const Byte>> xmp;
};

enum class ByteOrder : Byte { little = 0, big = 1 };

constexpr std::size_t TIFF_HEADER_OFFSET = 6;
constexpr std::size_t MAX_IFD_ENTRIES = 64;
constexpr std::uint16_t TIFF_MAGIC = 42;
constexpr std::uint16_t EXIF_ARTIST_TAG = 0x013B;
constexpr std::uint16_t EXIF_ASCII_TYPE = 0x0002;

template <std::size_t N>
[[nodiscard]] std::optional<std::size_t>
searchSig(std::span<const Byte> vec, const std::array<Byte, N> &sig) {
  if constexpr (N == 0) {
    return 0;
  }
  if (vec.size() < N) {
    return std::nullopt;
  }
  const Byte *const begin = vec.data();
  const Byte *const end = begin + (vec.size() - N + 1);
  const Byte *current = begin;
  while (current < end) {
    const auto remaining = static_cast<std::size_t>(end - current);
    const void *found = std::memchr(current, sig[0], remaining);
    if (found == nullptr) {
      return std::nullopt;
    }
    current = static_cast<const Byte *>(found);
    if (N == 1 || std::memcmp(current, sig.data(), N) == 0) {
      return static_cast<std::size_t>(current - begin);
    }
    ++current;
  }
  return std::nullopt;
}

[[nodiscard]] std::uint16_t readExif16(std::span<const Byte> data,
                                       std::size_t offset,
                                       ByteOrder byte_order) {
  return byte_order == ByteOrder::big ? readBe16At(data, offset)
                                      : readLe16At(data, offset);
}

[[nodiscard]] std::uint32_t readExif32(std::span<const Byte> data,
                                       std::size_t offset,
                                       ByteOrder byte_order) {
  return byte_order == ByteOrder::big ? readBe32At(data, offset)
                                      : readLe32At(data, offset);
}

[[nodiscard]] RiffChunkSet findRelevantChunks(std::span<const Byte> riff_file) {
  RiffChunkSet chunks;
  RiffChunkCursor cursor(riff_file);
  while (const auto chunk = cursor.next()) {
    if (!chunks.iccp && std::ranges::equal(chunk->tag, ICCP_CHUNK_TAG)) {
      chunks.iccp = chunk->data;
    } else if (!chunks.exif && std::ranges::equal(chunk->tag, EXIF_CHUNK_TAG)) {
      chunks.exif = chunk->data;
    } else if (!chunks.xmp && std::ranges::equal(chunk->tag, XMP_CHUNK_TAG)) {
      chunks.xmp = chunk->data;
    }
  }
  return chunks;
}

// Offset of the embedded profile within `iccp_data`, or nullopt when this is
// not a wbpdv payload. Returning it saves the recovery path a second scan.
[[nodiscard]] std::optional<std::size_t>
findIccProfileStart(std::span<const Byte> iccp_data) {
  const auto icc_pos = searchSig(iccp_data, ICC_PROFILE_SIGNATURE);
  if (!icc_pos || *icc_pos < ICC_SIG_OFFSET_FROM_PROFILE_START) {
    return std::nullopt;
  }
  const std::size_t profile_start =
      *icc_pos - ICC_SIG_OFFSET_FROM_PROFILE_START;
  const auto profile_data = iccp_data.subspan(profile_start);
  if (!spanHasRange(profile_data, WEBP_EXTRACT_OFFSETS.kdf_metadata,
                    KDF_METADATA_REGION_BYTES)) {
    return std::nullopt;
  }
  // Unlike the Bluesky path, which derives both offsets from where the marker
  // is found, this path decrypts at the fixed template offset. Require the
  // marker exactly where that offset implies rather than anywhere in the
  // profile: a displaced marker can never decrypt, so it should be reported as
  // "not a wbpdv image" instead of costing the user a KEY/PIN prompt and a full
  // Argon2id derivation first.
  const auto wdv_pos = searchSig(profile_data, WDV_SIGNATURE);
  if (!wdv_pos || checkedAddSize(*wdv_pos, WDV_SIGNATURE_SPAN,
                                 "Image File Error: Corrupt profile "
                                 "location.") !=
                      WEBP_EXTRACT_OFFSETS.encrypted_file) {
    return std::nullopt;
  }
  return profile_start;
}

// Offset of the WDV marker within `exif_data`, or nullopt when it is absent or
// too close to the start for the KDF metadata that precedes it.
[[nodiscard]] std::optional<std::size_t>
findBlueskyWdvMarker(std::span<const Byte> exif_data) {
  const auto wdv_pos = searchSig(exif_data, WDV_SIGNATURE);
  if (!wdv_pos || *wdv_pos < BLUESKY_WDV_TO_KDF ||
      !spanHasRange(exif_data, *wdv_pos - BLUESKY_WDV_TO_KDF,
                    KDF_METADATA_REGION_BYTES)) {
    return std::nullopt;
  }
  return wdv_pos;
}

[[nodiscard]] ByteOrder parseExifByteOrder(std::span<const Byte> exif_data) {
  requireSpanRange(exif_data, TIFF_HEADER_OFFSET, 8, CORRUPT_EXIF_ERROR);
  if (exif_data[TIFF_HEADER_OFFSET] == 'M' &&
      exif_data[TIFF_HEADER_OFFSET + 1] == 'M') {
    return ByteOrder::big;
  }
  if (exif_data[TIFF_HEADER_OFFSET] == 'I' &&
      exif_data[TIFF_HEADER_OFFSET + 1] == 'I') {
    return ByteOrder::little;
  }
  throw std::runtime_error(CORRUPT_EXIF_ERROR);
}

[[nodiscard]] std::size_t findExifArtistEnd(std::span<const Byte> exif_data) {
  requireSpanRange(exif_data, 0, EXIF_HEADER_SIGNATURE.size(),
                   CORRUPT_EXIF_ERROR);
  if (!std::ranges::equal(exif_data.first(EXIF_HEADER_SIGNATURE.size()),
                          EXIF_HEADER_SIGNATURE)) {
    throw std::runtime_error(
        "Image File Error: Cannot locate EXIF data in image.");
  }

  const ByteOrder byte_order = parseExifByteOrder(exif_data);
  if (readExif16(exif_data, TIFF_HEADER_OFFSET + 2, byte_order) != TIFF_MAGIC) {
    throw std::runtime_error(CORRUPT_EXIF_ERROR);
  }
  const std::size_t ifd_count_offset =
      checkedAddSize(TIFF_HEADER_OFFSET,
                     static_cast<std::size_t>(readExif32(
                         exif_data, TIFF_HEADER_OFFSET + 4, byte_order)),
                     CORRUPT_EXIF_ERROR);
  requireSpanRange(exif_data, ifd_count_offset, 2, CORRUPT_EXIF_ERROR);
  const std::uint16_t ifd_count =
      readExif16(exif_data, ifd_count_offset, byte_order);
  if (ifd_count == 0 || ifd_count > MAX_IFD_ENTRIES) {
    throw std::runtime_error(CORRUPT_EXIF_ERROR);
  }

  for (std::uint16_t i = 0; i < ifd_count; ++i) {
    const std::size_t entry_index_bytes =
        checkedMulSize(static_cast<std::size_t>(i), 12, CORRUPT_EXIF_ERROR);
    const std::size_t entry_off =
        checkedSum(CORRUPT_EXIF_ERROR, ifd_count_offset, 2, entry_index_bytes);
    requireSpanRange(exif_data, entry_off, 12, CORRUPT_EXIF_ERROR);
    if (readExif16(exif_data, entry_off, byte_order) != EXIF_ARTIST_TAG) {
      continue;
    }
    const std::uint16_t type = readExif16(exif_data, entry_off + 2, byte_order);
    const std::uint32_t artist_count =
        readExif32(exif_data, entry_off + 4, byte_order);
    const std::uint32_t artist_tiff_offset =
        readExif32(exif_data, entry_off + 8, byte_order);
    if (type != EXIF_ASCII_TYPE || artist_count == 0) {
      throw std::runtime_error(CORRUPT_EXIF_ERROR);
    }
    const std::size_t artist_data_offset = checkedAddSize(
        TIFF_HEADER_OFFSET, static_cast<std::size_t>(artist_tiff_offset),
        CORRUPT_EXIF_ERROR);
    requireSpanRange(exif_data, artist_data_offset,
                     static_cast<std::size_t>(artist_count),
                     CORRUPT_EXIF_ERROR);
    return checkedAddSize(artist_data_offset,
                          static_cast<std::size_t>(artist_count),
                          CORRUPT_EXIF_ERROR);
  }
  throw std::runtime_error(CORRUPT_EXIF_ERROR);
}

constexpr std::size_t MAX_RECOVERY_NAME_ATTEMPTS = 10000;

[[nodiscard]] fs::path safeRecoveryPath(std::string &decrypted_filename) {
  SensitiveStringGuard name_guard(decrypted_filename);
  constexpr std::size_t MAX_RECOVERED_FILENAME_LEN = 255;
  if (decrypted_filename.empty() ||
      decrypted_filename.size() > MAX_RECOVERED_FILENAME_LEN) {
    throw std::runtime_error(
        "File Recovery Error: Recovered filename is unsafe.");
  }
  fs::path parsed(decrypted_filename);
  name_guard.wipe();
  if (parsed.has_root_path() || parsed.has_parent_path() ||
      parsed != parsed.filename() || !hasSafeEmbeddedFilename(parsed)) {
    throw std::runtime_error(
        "File Recovery Error: Recovered filename is unsafe.");
  }
  return parsed.filename();
}

void commitRecoveredFile(OutputFile &output_file, const fs::path &output_base,
                         std::size_t recovered_size) {
  syncFdOrThrow(output_file.fd(),
                "Write File Error: Failed to sync output file: ");
  // The no-replace publish is the existence check, so there is no
  // exists-then-create window: on a taken name the already-written bytes are
  // simply offered the next collision candidate.
  fs::path committed_path;
  for (std::size_t i = 0; i <= MAX_RECOVERY_NAME_ATTEMPTS; ++i) {
    fs::path candidate =
        i == 0 ? output_base : recoveryCollisionCandidate(output_base, i);
    if (output_file.publish(candidate)) {
      committed_path = std::move(candidate);
      break;
    }
  }
  if (committed_path.empty()) {
    throw std::runtime_error(
        "Write File Error: Unable to create a unique output filename.");
  }
  std::println("\nExtracted hidden file: {} ({} bytes).\n\nComplete! Please "
               "check your file.\n",
               committed_path.string(), recovered_size);
}

void decryptInflateAndWrite(vBytes &image_vec, const ProfileOffsets &offsets,
                            std::string_view corrupt_error,
                            bool framing_already_checked = false) {
  requireSpanRange(image_vec, offsets.kdf_metadata, KDF_METADATA_REGION_BYTES,
                   corrupt_error);
  // From a successful decryption on, image_vec holds the compressed plaintext.
  // Guard it before decrypting so every exit path scrubs it, including a
  // filename or inflate failure after authentication succeeded.
  SensitiveBytesGuard plaintext_guard(image_vec);
  // Validate KDF metadata and ciphertext framing once before prompting.
  const ValidatedProfile validated = validateProfileForRecovery(
      byteSpan(image_vec), offsets, framing_already_checked);
  auto result = decryptDataFileInPlace(image_vec, validated);
  if (!result) {
    throw std::runtime_error(
        validated.prompt == PinPrompt::key
            ? "File Recovery Error: Invalid recovery KEY or file is corrupt."
            : "File Recovery Error: Invalid PIN or file is corrupt.");
  }
  const fs::path output_base = safeRecoveryPath(result->filename);
  result->wipeFilename();

  // Inflate straight from image_vec[body_offset..] into the output file: no
  // filename-prefix memmove, the recovered plaintext is never held in memory
  // as a whole, and the file has no name until complete.
  OutputFile output_file = OutputFile::create(PRIVATE_FILE_MODE);
  const std::size_t recovered_size = zlibInflateToFd(
      byteSpan(image_vec).subspan(result->body_offset), output_file.fd());
  plaintext_guard.wipe();
  commitRecoveredFile(output_file, output_base, recovered_size);
}

void recoverFromIccPath(vBytes &image_vec, std::span<const Byte> iccp_data,
                        std::size_t profile_start) {
  // Trim any trailing chunks in O(1) and adjust offsets instead of shifting
  // the entire ICCP profile to index 0 with memmove().
  const std::size_t profile_offset =
      static_cast<std::size_t>(iccp_data.data() - image_vec.data()) +
      profile_start;
  const std::size_t profile_length = iccp_data.size() - profile_start;
  image_vec.resize(profile_offset + profile_length);

  const ProfileOffsets shifted_offsets = {
      profile_offset + WEBP_EXTRACT_OFFSETS.kdf_metadata,
      profile_offset + WEBP_EXTRACT_OFFSETS.encrypted_file};
  decryptInflateAndWrite(image_vec, shifted_offsets,
                         "File Recovery Error: Embedded profile is corrupt.");
}

[[nodiscard]] bool isXmlTagBoundary(Byte b) noexcept {
  return b == '>' || b == '/' || std::isspace(static_cast<unsigned char>(b)) != 0;
}

// Locates `<tag ...>inner</tag>` inside `xml`, returning `inner` if present,
// nullopt if `<tag` does not appear, or throwing `xmp_error` if `<tag` is
// present but malformed/unclosed.
[[nodiscard]] std::optional<std::span<const Byte>>
findXmlElementInner(std::span<const Byte> xml, std::string_view tag,
                    const char *xmp_error) {
  const std::string open_prefix = std::format("<{}", tag);
  const std::string close_prefix = std::format("</{}", tag);
  const std::span<const Byte> open_bytes(
      reinterpret_cast<const Byte *>(open_prefix.data()), open_prefix.size());
  const std::span<const Byte> close_bytes(
      reinterpret_cast<const Byte *>(close_prefix.data()), close_prefix.size());

  std::size_t search_from = 0;
  std::optional<std::size_t> open_pos;
  while (search_from + open_bytes.size() <= xml.size()) {
    const auto it = std::search(
        xml.begin() + static_cast<std::ptrdiff_t>(search_from), xml.end(),
        open_bytes.begin(), open_bytes.end());
    if (it == xml.end()) {
      break;
    }
    const auto pos = static_cast<std::size_t>(std::distance(xml.begin(), it));
    const std::size_t after = pos + open_bytes.size();
    if (after < xml.size() && isXmlTagBoundary(xml[after])) {
      open_pos = pos;
      break;
    }
    search_from = pos + 1;
  }
  if (!open_pos) {
    return std::nullopt;
  }

  const auto gt_it = std::find(
      xml.begin() + static_cast<std::ptrdiff_t>(*open_pos + open_bytes.size()),
      xml.end(), static_cast<Byte>('>'));
  if (gt_it == xml.end()) {
    throw std::runtime_error(xmp_error);
  }
  const auto gt_pos =
      static_cast<std::size_t>(std::distance(xml.begin(), gt_it));
  if (gt_pos > *open_pos && xml[gt_pos - 1] == '/') {
    return std::nullopt;
  }
  const std::size_t inner_begin = gt_pos + 1;

  std::size_t close_search = inner_begin;
  while (close_search + close_bytes.size() <= xml.size()) {
    const auto it = std::search(
        xml.begin() + static_cast<std::ptrdiff_t>(close_search), xml.end(),
        close_bytes.begin(), close_bytes.end());
    if (it == xml.end()) {
      break;
    }
    const auto pos = static_cast<std::size_t>(std::distance(xml.begin(), it));
    const std::size_t after = pos + close_bytes.size();
    if (after < xml.size() &&
        (xml[after] == '>' ||
         std::isspace(static_cast<unsigned char>(xml[after])) != 0)) {
      return xml.subspan(inner_begin, pos - inner_begin);
    }
    close_search = pos + 1;
  }
  throw std::runtime_error(xmp_error);
}

[[nodiscard]] vBytes extractXmpOverflowData(std::span<const Byte> xmp_data) {
  constexpr const char *XMP_ERROR = "File Extraction Error: Corrupt XMP data.";
  if (xmp_data.empty()) {
    return {};
  }
  const auto creator = findXmlElementInner(xmp_data, "dc:creator", XMP_ERROR);
  if (!creator) {
    return {};
  }
  const auto seq = findXmlElementInner(*creator, "rdf:Seq", XMP_ERROR);
  if (!seq) {
    return {};
  }
  const auto item = findXmlElementInner(*seq, "rdf:li", XMP_ERROR);
  if (!item) {
    return {};
  }

  std::size_t base64_begin = 0;
  std::size_t base64_end = item->size();
  while (base64_begin < base64_end &&
         std::isspace(static_cast<unsigned char>((*item)[base64_begin])) != 0) {
    ++base64_begin;
  }
  while (base64_end > base64_begin &&
         std::isspace(static_cast<unsigned char>((*item)[base64_end - 1])) !=
             0) {
    --base64_end;
  }
  if (base64_end <= base64_begin) {
    throw std::runtime_error(XMP_ERROR);
  }
  const std::span<const Byte> base64_span =
      item->subspan(base64_begin, base64_end - base64_begin);
  vBytes decoded;
  appendBase64AsBinary(base64_span, decoded, MAX_BLUESKY_UPLOAD_SIZE);
  return decoded;
}

void recoverFromBlueskyPath(vBytes &image_vec, std::span<const Byte> exif_data,
                            std::span<const Byte> xmp_data,
                            std::size_t wdv_pos) {
  const std::size_t kdf_offset = wdv_pos - BLUESKY_WDV_TO_KDF;
  const std::size_t encrypted_offset =
      checkedAddSize(wdv_pos, WDV_SIGNATURE_SPAN, CORRUPT_EXIF_ERROR);
  const std::size_t artist_end = findExifArtistEnd(exif_data);
  if (wdv_pos >= artist_end || encrypted_offset > artist_end) {
    throw std::runtime_error(CORRUPT_EXIF_ERROR);
  }

  // Bluesky keeps overflow encrypted bytes in XMP only when the EXIF artist
  // field was not large enough to hold the full ciphertext. Reject an
  // oversized Artist field before doing any XMP scan or Base64 allocation.
  (void)checkedBlueskyProfileSize(artist_end, 0);
  const ProfileOffsets bluesky_offsets = {kdf_offset, encrypted_offset};
  const bool exif_complete =
      hasCompleteCiphertextFraming(exif_data.first(artist_end), bluesky_offsets);

  vBytes xmp_overflow;
  if (!exif_complete) {
    xmp_overflow = extractXmpOverflowData(xmp_data);
  }
  const std::size_t profile_size =
      checkedBlueskyProfileSize(artist_end, xmp_overflow.size());

  // The strict Bluesky limit above is checked before allocation, so this copy
  // is bounded to 2,000,000 bytes even if a hostile input contains an enormous
  // EXIF chunk. Moving it into image_vec also releases the original image's
  // potentially much larger backing allocation before PIN derivation/inflate.
  vBytes profile(profile_size);
  std::memcpy(profile.data(), exif_data.data(), artist_end);
  if (!xmp_overflow.empty()) {
    std::memcpy(profile.data() + static_cast<std::ptrdiff_t>(artist_end),
                xmp_overflow.data(), xmp_overflow.size());
  }
  image_vec = std::move(profile);
  if (!exif_complete && xmp_overflow.empty()) {
    if (artist_end - encrypted_offset >= MAX_EXIF_ENCRYPTED_DATA) {
      throw std::runtime_error(
          "File Recovery Error: Embedded data is incomplete. The XMP metadata "
          "that holds the rest of the encrypted data is missing; it may have "
          "been stripped by the platform or an image editor.");
    }
    throw std::runtime_error(CORRUPT_EXIF_ERROR);
  }
  decryptInflateAndWrite(image_vec, bluesky_offsets, CORRUPT_EXIF_ERROR,
                         /*framing_already_checked=*/exif_complete);
}
} // namespace

void recoverData(vBytes &image_vec) {
  const auto riff_file = parseRiffWebP(byteSpan(image_vec));
  const RiffChunkSet chunks = findRelevantChunks(riff_file);

  if (chunks.iccp) {
    if (const auto profile_start = findIccProfileStart(*chunks.iccp)) {
      recoverFromIccPath(image_vec, *chunks.iccp, *profile_start);
      return;
    }
  }

  if (chunks.exif) {
    if (const auto wdv_pos = findBlueskyWdvMarker(*chunks.exif)) {
      recoverFromBlueskyPath(image_vec, *chunks.exif,
                             chunks.xmp.value_or(std::span<const Byte>{}),
                             *wdv_pos);
      return;
    }
  }
  throw std::runtime_error("Image File Error: Signature check failure. This is "
                           "not a valid wbpdv file-embedded image.");
}
