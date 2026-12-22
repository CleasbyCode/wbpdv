#include "compression.h"

#include "io_utils.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <format>
#include <limits>
#include <memory>
#include <span>
#include <stdexcept>
#include <string_view>
#include <unistd.h>
#include <libdeflate.h>
#include <zlib.h>
namespace {

constexpr std::size_t ZLIB_BUFSIZE = 2 * 1024 * 1024;
constexpr std::size_t ZLIB_MIN_BUFSIZE = 64uz * 1024;
constexpr std::size_t STREAM_IO_BUFSIZE = 256uz * 1024;

// Size-tracking allocator that scrubs every freed block via sodium_memzero(),
// used for zlib and libdeflate internal windows/dictionaries so plaintext
// residue inside compression library state is wiped before returning to heap.
constexpr std::size_t SECURE_ALLOC_HEADER = alignof(std::max_align_t);
static_assert(SECURE_ALLOC_HEADER >= sizeof(std::size_t));

extern "C" void *secureCodecMalloc(std::size_t size) noexcept {
  if (size > std::numeric_limits<std::size_t>::max() - SECURE_ALLOC_HEADER) {
    return nullptr;
  }
  void *raw = std::malloc(SECURE_ALLOC_HEADER + size);
  if (raw == nullptr) {
    return nullptr;
  }
  std::memcpy(raw, &size, sizeof(size));
  return static_cast<Byte *>(raw) + SECURE_ALLOC_HEADER;
}

extern "C" void secureCodecFree(void *ptr) noexcept {
  if (ptr == nullptr) {
    return;
  }
  Byte *raw = static_cast<Byte *>(ptr) - SECURE_ALLOC_HEADER;
  std::size_t size = 0;
  std::memcpy(&size, raw, sizeof(size));
  sodium_memzero(raw, SECURE_ALLOC_HEADER + size);
  std::free(raw);
}

extern "C" voidpf secureZlibAlloc(voidpf /*opaque*/, uInt items,
                                  uInt size) noexcept {
  if (items != 0 &&
      static_cast<std::size_t>(size) >
          std::numeric_limits<std::size_t>::max() / items) {
    return Z_NULL;
  }
  void *ptr = secureCodecMalloc(static_cast<std::size_t>(items) * size);
  return ptr != nullptr ? ptr : Z_NULL;
}

extern "C" void secureZlibFree(voidpf /*opaque*/, voidpf address) noexcept {
  secureCodecFree(address);
}

struct LibdeflateCompressorGuard {
  libdeflate_compressor *c{nullptr};
  explicit LibdeflateCompressorGuard(int level) {
    libdeflate_options opts{};
    opts.sizeof_options = sizeof(opts);
    opts.malloc_func = secureCodecMalloc;
    opts.free_func = secureCodecFree;
    c = libdeflate_alloc_compressor_ex(level, &opts);
  }
  ~LibdeflateCompressorGuard() {
    if (c) {
      libdeflate_free_compressor(c);
    }
  }
  LibdeflateCompressorGuard(const LibdeflateCompressorGuard &) = delete;
  LibdeflateCompressorGuard &operator=(const LibdeflateCompressorGuard &) = delete;
};

struct ZlibGuard {
  z_stream strm{};
  bool inflate_mode{};

  explicit ZlibGuard(bool use_inflate, int level = Z_BEST_COMPRESSION)
      : inflate_mode(use_inflate) {
    strm.zalloc = secureZlibAlloc;
    strm.zfree = secureZlibFree;
    strm.opaque = Z_NULL;
    const int rc =
        inflate_mode ? inflateInit(&strm) : deflateInit(&strm, level);
    if (rc != Z_OK) {
      throw std::runtime_error(inflate_mode ? "zlib inflateInit failed."
                                            : "zlib deflateInit failed.");
    }
  }
  ~ZlibGuard() {
    if (inflate_mode) {
      inflateEnd(&strm);
    } else {
      deflateEnd(&strm);
    }
  }

  ZlibGuard(const ZlibGuard &) = delete;
  ZlibGuard &operator=(const ZlibGuard &) = delete;
};

// Adaptive sampling window size: avoids futile level-6 deflation on 256 KiB -
// 4 MiB already-compressed media/archives while keeping small files (<256 KiB)
// cheap to compress outright. Three windows (start, middle, end) never overlap.
[[nodiscard]] constexpr std::size_t probeWindowSize(std::size_t input_size) noexcept {
  if (input_size >= 4uz * 1024 * 1024) {
    return 256uz * 1024;
  }
  if (input_size >= 1uz * 1024 * 1024) {
    return 64uz * 1024;
  }
  if (input_size >= 256uz * 1024) {
    return 32uz * 1024;
  }
  return 0;
}

// Most hidden files (archives, media, encrypted data) are already compressed,
// and deflating them is pure cost. Sample three windows at level 1 and report
// whether they shrink by under 1%.
template <class WindowReader>
[[nodiscard]] bool looksIncompressibleWith(std::size_t total_size,
                                           WindowReader &&read_window) {
  const std::size_t window = probeWindowSize(total_size);
  if (window == 0) {
    return false;
  }
  LibdeflateCompressorGuard probe(1);
  if (!probe.c) {
    return false;
  }
  vBytes scratch(libdeflate_deflate_compress_bound(probe.c, window));
  SensitiveBytesGuard scratch_guard(scratch);
  std::size_t compressed = 0;
  for (const std::size_t start :
       {std::size_t{0}, (total_size - window) / 2, total_size - window}) {
    const std::span<const Byte> slice = read_window(start, window);
    if (slice.size() != window) {
      return false;
    }
    const std::size_t produced = libdeflate_deflate_compress(
        probe.c, slice.data(), window, scratch.data(), scratch.size());
    if (produced == 0) {
      return false;
    }
    compressed += produced;
  }
  return compressed * 100 >= 3 * window * 99;
}

[[nodiscard]] bool looksIncompressible(std::span<const Byte> data) {
  return looksIncompressibleWith(
      data.size(), [data](std::size_t start, std::size_t window) {
        return data.subspan(start, window);
      });
}

[[nodiscard]] bool preadFull(int fd, std::span<Byte> dest, off_t offset) {
  std::size_t done = 0;
  while (done < dest.size()) {
    const ssize_t rc = ::pread(fd, dest.data() + done, dest.size() - done,
                               offset + static_cast<off_t>(done));
    if (rc > 0) {
      done += static_cast<std::size_t>(rc);
      continue;
    }
    if (rc < 0 && errno == EINTR) {
      continue;
    }
    return false;
  }
  return true;
}

constexpr std::string_view DEFLATE_LIMIT_ERROR =
    "Zlib Compression Error: Compressed data exceeds maximum output size "
    "limit.";

bool refillInput(z_stream &strm, std::span<const Byte> input,
                 std::size_t &input_offset) {
  if (strm.avail_in != 0) {
    return true;
  }
  if (input_offset >= input.size()) {
    return false;
  }
  const std::size_t chunk_size = std::min<std::size_t>(
      input.size() - input_offset, std::numeric_limits<uInt>::max());
  strm.next_in = const_cast<Byte *>(input.data() +
                                    static_cast<std::ptrdiff_t>(input_offset));
  strm.avail_in = static_cast<uInt>(chunk_size);
  input_offset += chunk_size;
  return true;
}

void resetOutput(z_stream &strm, std::span<Byte> buffer) {
  strm.next_out = buffer.data();
  strm.avail_out = static_cast<uInt>(buffer.size());
}

[[nodiscard]] std::span<const Byte> writtenOutput(std::span<const Byte> buffer,
                                                  const z_stream &strm) {
  return buffer.first(buffer.size() - strm.avail_out);
}

[[nodiscard]] bool tryLibdeflateCompress(std::span<const Byte> input,
                                         std::size_t max_output_size, int level,
                                         vBytes &result) {
  LibdeflateCompressorGuard compressor(level);
  if (!compressor.c) {
    throw std::runtime_error("libdeflate: failed to allocate compressor.");
  }
  const std::size_t bound =
      libdeflate_zlib_compress_bound(compressor.c, input.size());
  // libdeflate accepts a destination smaller than its worst-case bound and
  // documents a zero return as meaning exactly one thing: the stream did not
  // fit in the space offered. Capping the allocation here is important for
  // small-output modes: highly compressible large inputs should not
  // transiently allocate an input-sized bound buffer.
  const std::size_t destination_capacity = std::min(bound, max_output_size);
  result.resize(destination_capacity);
  const std::size_t produced = libdeflate_zlib_compress(
      compressor.c, input.data(), input.size(), result.data(),
      destination_capacity);
  if (produced == 0) {
    if (destination_capacity < bound) {
      return false;
    }
    // The destination was the full worst-case bound, which libdeflate
    // guarantees is always sufficient, so a zero return here is a broken
    // invariant rather than an oversized payload.
    throw std::runtime_error(
        "Internal Error: libdeflate returned no output for a worst-case "
        "sized destination buffer.");
  }
  result.resize(produced);
  return true;
}

[[nodiscard]] bool tryZlibDeflateCompress(std::span<const Byte> input,
                                          std::size_t max_output_size,
                                          int level, vBytes &result) {
  ZlibGuard guard(false, level);
  z_stream &strm = guard.strm;
  const std::size_t buf_size =
      std::clamp(input.size(), ZLIB_MIN_BUFSIZE, ZLIB_BUFSIZE);
  vBytes buffer(buf_size);
  SensitiveBytesGuard buffer_guard(buffer);
  result.clear();
  const uLong bound = deflateBound(
      &strm, static_cast<uLong>(std::min(
                 input.size(),
                 static_cast<std::size_t>(std::numeric_limits<uLong>::max()))));
  // wbpdv is LP64 Linux-only, where uLong and std::size_t are both 64-bit, so
  // narrowing the bound cannot lose value.
  static_assert(sizeof(uLong) <= sizeof(std::size_t));
  result.reserve(std::min(static_cast<std::size_t>(bound), max_output_size));
  std::size_t input_offset = 0;
  refillInput(strm, input, input_offset);
  while (true) {
    resetOutput(strm, buffer);
    const int ret =
        deflate(&strm, (input_offset >= input.size() && strm.avail_in == 0)
                           ? Z_FINISH
                           : Z_NO_FLUSH);
    if (ret == Z_STREAM_ERROR) {
      throw std::runtime_error("zlib deflate failed.");
    }
    const auto chunk = writtenOutput(buffer, strm);
    if (chunk.size() > max_output_size ||
        result.size() > max_output_size - chunk.size()) {
      return false;
    }
    if (!chunk.empty()) {
      const std::size_t offset = result.size();
      result.resize(offset + chunk.size());
      std::memcpy(result.data() + static_cast<std::ptrdiff_t>(offset),
                  chunk.data(), chunk.size());
    }
    if (ret == Z_STREAM_END) {
      return true;
    }
    if (strm.avail_in == 0) {
      refillInput(strm, input, input_offset);
    }
  }
}

// Inflates `input` straight into `fd` through one fixed-size buffer, so the
// recovered plaintext never exists as a whole in memory: no multi-hundred-MiB
// allocation, and no growth reallocations that would free unwiped plaintext
// copies back to the heap.
[[nodiscard]] std::size_t inflateToFd(std::span<const Byte> input, int fd,
                                      std::size_t max_output_size) {
  ZlibGuard guard(true);
  z_stream &strm = guard.strm;
  const std::size_t desired_buf =
      input.size() > ZLIB_BUFSIZE / 4 ? ZLIB_BUFSIZE : input.size() * 4;
  const std::size_t buf_size =
      std::clamp(desired_buf, ZLIB_MIN_BUFSIZE, ZLIB_BUFSIZE);
  vBytes buffer(buf_size);
  SensitiveBytesGuard buffer_guard(buffer);
  std::size_t total_written = 0;
  std::size_t input_offset = 0;
  auto flush_output = [&] {
    const auto chunk = writtenOutput(buffer, strm);
    if (chunk.size() > max_output_size - total_written) {
      throw std::runtime_error("Zlib Compression Error: Inflated data exceeds "
                               "maximum program size limit.");
    }
    writeAllToFd(fd, chunk);
    total_written += chunk.size();
  };
  while (true) {
    refillInput(strm, input, input_offset);
    resetOutput(strm, buffer);
    const int ret = inflate(&strm, Z_NO_FLUSH);
    const bool output_was_full = (strm.avail_out == 0);
    if (ret == Z_OK || ret == Z_STREAM_END || ret == Z_BUF_ERROR) {
      flush_output();
    }
    if (ret == Z_STREAM_END) {
      // A payload is exactly one zlib stream.  Accepting bytes after the end
      // would make authenticated-but-malformed payloads ambiguous and would
      // silently accept concatenated streams while decoding only the first.
      if (strm.avail_in != 0 || input_offset != input.size()) {
        throw std::runtime_error(
            "zlib inflate failed: trailing data after stream end.");
      }
      break;
    }
    if (ret == Z_OK) {
      continue;
    }
    if (ret == Z_BUF_ERROR) {
      if (strm.avail_in == 0) {
        if (refillInput(strm, input, input_offset)) {
          continue;
        }
        // Input exhausted without Z_STREAM_END: the stream is truncated.
        throw std::runtime_error("zlib inflate failed: truncated stream "
                                 "(Z_STREAM_END not reached).");
      }
      if (output_was_full) {
        continue;
      }
      throw std::runtime_error("zlib inflate failed: stalled stream.");
    }
    throw std::runtime_error(std::format(
        "zlib inflate failed: {}", strm.msg ? strm.msg : std::to_string(ret)));
  }
  return total_written;
}
} // namespace

void zlibDeflate(vBytes &data_vec, std::size_t max_output_size,
                 bool allow_store_only) {
  SensitiveBytesGuard input_guard(data_vec);

  // Only consider the sampling shortcut when the caller allows stored blocks
  // (standard mode, where max_output_size already accounts for the cover
  // image, ICCP profile, filename and encryption overhead) and the stored
  // representation fits within max_output_size. Mixed-compressibility inputs
  // can look incompressible at the sampled windows while compressing well
  // overall; if a stored attempt still exceeds the budget, retry with normal
  // level-6 compression.
  const bool store_only =
      allow_store_only &&
      storedZlibFits(data_vec.size(), max_output_size) &&
      looksIncompressible(data_vec);

  vBytes result;
  SensitiveBytesGuard result_guard(result);

  // Use libdeflate L6 for inputs up to LIBDEFLATE_WHOLE_BUFFER_LIMIT (ratio/
  // speed sweet spot) and streaming zlib L6 above it. Level 0 / Z_NO_COMPRESSION
  // emits stored blocks when sampling indicates an incompressible payload.
  const bool use_libdeflate = data_vec.size() <= LIBDEFLATE_WHOLE_BUFFER_LIMIT;
  auto compress_once = [&](bool stored) {
    if (use_libdeflate) {
      return tryLibdeflateCompress(byteSpan(data_vec), max_output_size,
                                   stored ? 0 : 6, result);
    }
    return tryZlibDeflateCompress(
        byteSpan(data_vec), max_output_size,
        stored ? Z_NO_COMPRESSION : Z_DEFAULT_COMPRESSION, result);
  };

  bool fitted = compress_once(store_only);
  if (!fitted && store_only) {
    if (!result.empty()) {
      sodium_memzero(result.data(), result.size());
    }
    fitted = compress_once(/*stored=*/false);
  }
  if (!fitted) {
    throw std::runtime_error(std::string(DEFLATE_LIMIT_ERROR));
  }
  input_guard.wipe(); // scrub the plaintext input before releasing it
  data_vec = std::move(result);
  // data_vec now owns the compressed bytes, which the caller keeps guarded
  // until encryptDataFile() consumes and wipes them.
  result_guard.release();
}

std::size_t zlibInflateToFd(std::span<const Byte> compressed, int fd) {
  return inflateToFd(compressed, fd, MAX_PROGRAM_FILE_SIZE);
}

bool storedZlibFits(std::size_t input_size,
                    std::size_t max_output_size) noexcept {
  constexpr std::size_t MAX_STORED_BLOCK = 65535;
  const std::size_t blocks =
      input_size == 0 ? 1 : ((input_size - 1) / MAX_STORED_BLOCK) + 1;
  const std::size_t overhead = 2 + (5 * blocks) + 4;
  return input_size <= max_output_size &&
         overhead <= max_output_size - input_size;
}

bool looksIncompressibleFd(int fd, std::size_t file_size) {
  const std::size_t window = probeWindowSize(file_size);
  if (window == 0 || fd < 0) {
    return false;
  }
  vBytes sample(window);
  SensitiveBytesGuard sample_guard(sample);
  return looksIncompressibleWith(
      file_size, [fd, &sample](std::size_t start,
                               std::size_t win) -> std::span<const Byte> {
        const auto dest = std::span<Byte>(sample.data(), win);
        if (!preadFull(fd, dest, static_cast<off_t>(start))) {
          return {};
        }
        return dest;
      });
}

void streamStoredZlibFromFile(
    OpenedInputFile &file, const fs::path &path, std::size_t max_output_size,
    const std::function<void(std::span<const Byte>)> &sink) {
  const std::size_t expected_size = file.size();
  if (!storedZlibFits(expected_size, max_output_size)) {
    throw std::runtime_error(std::string(DEFLATE_LIMIT_ERROR));
  }
  constexpr std::size_t MAX_STORED_BLOCK = 65535;
  std::size_t emitted = 0;
  auto emit = [&](std::span<const Byte> chunk) {
    if (chunk.size() > max_output_size - emitted) {
      throw std::runtime_error(std::string(DEFLATE_LIMIT_ERROR));
    }
    emitted += chunk.size();
    sink(chunk);
  };

  static constexpr std::array<Byte, 2> ZLIB_HEADER{0x78, 0x01};
  emit(ZLIB_HEADER);

  vBytes block_buf(MAX_STORED_BLOCK);
  SensitiveBytesGuard block_guard(block_buf);
  uLong checksum = ::adler32(0L, Z_NULL, 0);
  std::size_t total_read = 0;

  while (total_read < expected_size) {
    const std::size_t want =
        std::min<std::size_t>(MAX_STORED_BLOCK, expected_size - total_read);
    std::size_t got = 0;
    while (got < want) {
      const std::size_t rc = file.readChunk(
          std::span<Byte>(block_buf.data() + got, want - got), path);
      if (rc == 0) {
        break;
      }
      got += rc;
    }
    if (got != want) {
      file.verifyAtEof(total_read + got, path);
    }
    total_read += got;
    const bool is_final = (total_read == expected_size);
    const auto len16 = static_cast<std::uint16_t>(got);
    const auto nlen16 = static_cast<std::uint16_t>(~len16);
    const std::array<Byte, 5> header{
        static_cast<Byte>(is_final ? 0x01 : 0x00),
        static_cast<Byte>(len16 & 0xFFU),
        static_cast<Byte>((len16 >> 8) & 0xFFU),
        static_cast<Byte>(nlen16 & 0xFFU),
        static_cast<Byte>((nlen16 >> 8) & 0xFFU),
    };
    emit(header);
    emit(std::span<const Byte>(block_buf.data(), got));
    checksum =
        ::adler32(checksum, block_buf.data(), static_cast<uInt>(got));
  }
  file.verifyAtEof(total_read, path);

  const std::array<Byte, 4> trailer{
      static_cast<Byte>((checksum >> 24) & 0xFFU),
      static_cast<Byte>((checksum >> 16) & 0xFFU),
      static_cast<Byte>((checksum >> 8) & 0xFFU),
      static_cast<Byte>(checksum & 0xFFU),
  };
  emit(trailer);
}

void streamDeflateZlibFromFile(
    OpenedInputFile &file, const fs::path &path, std::size_t max_output_size,
    const std::function<void(std::span<const Byte>)> &sink) {
  ZlibGuard guard(false, Z_DEFAULT_COMPRESSION);
  z_stream &strm = guard.strm;
  vBytes in_buf(STREAM_IO_BUFSIZE);
  vBytes out_buf(STREAM_IO_BUFSIZE);
  SensitiveBytesGuard in_guard(in_buf);
  SensitiveBytesGuard out_guard(out_buf);

  const std::size_t expected_size = file.size();
  std::size_t total_read = 0;
  std::size_t emitted = 0;

  while (true) {
    if (strm.avail_in == 0 && total_read < expected_size) {
      const std::size_t want =
          std::min<std::size_t>(in_buf.size(), expected_size - total_read);
      const std::size_t rc =
          file.readChunk(std::span<Byte>(in_buf.data(), want), path);
      if (rc == 0) {
        file.verifyAtEof(total_read, path);
      }
      total_read += rc;
      strm.next_in = in_buf.data();
      strm.avail_in = static_cast<uInt>(rc);
    }
    const int flush =
        (total_read >= expected_size && strm.avail_in == 0) ? Z_FINISH
                                                            : Z_NO_FLUSH;
    resetOutput(strm, out_buf);
    const int ret = deflate(&strm, flush);
    if (ret == Z_STREAM_ERROR) {
      throw std::runtime_error("zlib deflate failed.");
    }
    const auto chunk = writtenOutput(out_buf, strm);
    if (!chunk.empty()) {
      if (chunk.size() > max_output_size - emitted) {
        throw std::runtime_error(std::string(DEFLATE_LIMIT_ERROR));
      }
      emitted += chunk.size();
      sink(chunk);
    }
    if (ret == Z_STREAM_END) {
      break;
    }
  }
  file.verifyAtEof(total_read, path);
}
