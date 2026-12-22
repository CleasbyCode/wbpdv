#pragma once

#include "common.h"

#include <csignal>
#include <limits>
#include <optional>
#include <span>
#include <stdexcept>
#include <string_view>
#include <sys/stat.h>

// Disables ordinary process core dumps (RLIMIT_CORE = 0) and marks the process
// non-dumpable (PR_SET_DUMPABLE = 0) so sensitive keys/plaintext are protected
// from core files and non-privileged ptrace/procfs inspection.
void hardenProcessMemory() noexcept;

#ifdef WBPDV_TESTING
namespace detail {
// Test hook: when non-zero, the Nth new page-lock registry insertion simulates
// std::bad_alloc so callers can verify exception-safe lock rollback.
void setPageLockAllocFailCountdownForTest(std::size_t countdown) noexcept;
} // namespace detail
#endif

// Escapes ASCII controls, C1 controls, Unicode bidirectional formatting
// characters, and invalid UTF-8 bytes, and bounds the displayed length so
// externally supplied filenames/paths are safe in diagnostic messages.
[[nodiscard]] std::string sanitizeForDiagnostic(std::string_view input,
                                                std::size_t max_len = 128);

[[nodiscard]] bool hasValidFilename(const fs::path &p);
// Returns nullptr when p.filename() is usable as an embedded/recovered
// filename, otherwise a static description of the first rule it breaks, for
// callers that report why a name was rejected. Applies hasValidFilename's
// character rules plus the reserved-name rules: rejects ".", "..", a leading
// '.' or '-', a trailing space or '.', invalid UTF-8, and Unicode C1 or
// bidirectional control characters.
[[nodiscard]] const char *embeddedFilenameProblem(const fs::path &p);
// hasValidFilename plus the reserved-name rules used for embedded/recovered
// filenames: rejects ".", "..", a leading '.' or '-', and a trailing space or '.'.
[[nodiscard]] bool hasSafeEmbeddedFilename(const fs::path &p);
[[nodiscard]] bool hasFileExtension(const fs::path &p, std::string_view ext);
[[nodiscard]] vBytes
readFile(const fs::path &path,
         FileTypeCheck file_type = FileTypeCheck::data_file);

// A validated, opened regular input file whose size was captured from fstat()
// on the opened descriptor. Supports either reading the whole file into memory
// or streaming chunks sequentially while still detecting concurrent growth or
// truncation.
class OpenedInputFile {
public:
  [[nodiscard]] static OpenedInputFile
  open(const fs::path &path,
       FileTypeCheck file_type = FileTypeCheck::data_file);

  OpenedInputFile(OpenedInputFile &&) = delete;
  OpenedInputFile &operator=(OpenedInputFile &&) = delete;
  OpenedInputFile(const OpenedInputFile &) = delete;
  OpenedInputFile &operator=(const OpenedInputFile &) = delete;
  ~OpenedInputFile();

  [[nodiscard]] int fd() const noexcept { return fd_; }
  [[nodiscard]] std::size_t size() const noexcept { return size_; }

  [[nodiscard]] vBytes readAll(const fs::path &path);
  [[nodiscard]] std::size_t readChunk(std::span<Byte> dest,
                                      const fs::path &path);
  void verifyAtEof(std::size_t total_read, const fs::path &path);

private:
  OpenedInputFile(int fd, std::size_t size) noexcept : fd_(fd), size_(size) {}

  int fd_{-1};
  std::size_t size_{0};
};

// One top-level chunk of a RIFF/WEBP file. `whole` is the 8-byte header, the
// data and its pad byte; only the final chunk may lack an odd-size pad byte
// (some muxers omit it), in which case whole.size() == 8 + data.size().
struct RiffChunk {
  std::span<const Byte> tag;
  std::span<const Byte> data;
  std::span<const Byte> whole;
};

// Validates the RIFF/WEBP header and returns `file` trimmed to the RIFF size.
// Throws on anything that is not a well-formed WEBP container header.
[[nodiscard]] std::span<const Byte> parseRiffWebP(std::span<const Byte> file);
// Incremental cursor over top-level chunks of a span returned by parseRiffWebP.
// Uses constant memory; next() throws on a chunk that overruns the container.
class RiffChunkCursor {
public:
  explicit RiffChunkCursor(std::span<const Byte> riff_file) noexcept
      : riff_file_(riff_file) {}

  [[nodiscard]] std::optional<RiffChunk> next();

private:
  std::span<const Byte> riff_file_;
  std::size_t offset_{12};
};

[[nodiscard]] inline std::span<Byte> byteSpan(vBytes &data) noexcept {
  return {data.data(), data.size()};
}

[[nodiscard]] inline std::span<const Byte>
byteSpan(const vBytes &data) noexcept {
  return {data.data(), data.size()};
}

[[nodiscard]] inline bool spanHasRange(std::span<const Byte> data,
                                       std::size_t index, std::size_t length) {
  return index <= data.size() && length <= (data.size() - index);
}

[[nodiscard]] inline std::size_t
checkedAddSize(std::size_t lhs, std::size_t rhs, std::string_view message) {
  if (lhs > std::numeric_limits<std::size_t>::max() - rhs) {
    throw std::runtime_error(std::string(message));
  }
  return lhs + rhs;
}

[[nodiscard]] inline std::size_t
checkedMulSize(std::size_t lhs, std::size_t rhs, std::string_view message) {
  if (lhs != 0 && rhs > std::numeric_limits<std::size_t>::max() / lhs) {
    throw std::runtime_error(std::string(message));
  }
  return lhs * rhs;
}

// Overflow-checked sum of three or more terms, so callers stop threading the
// same error message through a chain of checkedAddSize calls.
template <class... Rest>
[[nodiscard]] inline std::size_t checkedSum(std::string_view message,
                                            std::size_t first, Rest... rest) {
  std::size_t total = first;
  ((total = checkedAddSize(total, static_cast<std::size_t>(rest), message)),
   ...);
  return total;
}

inline void requireSpanRange(std::span<const Byte> data, std::size_t index,
                             std::size_t length, std::string_view message) {
  if (!spanHasRange(data, index, length)) {
    throw std::runtime_error(std::string(message));
  }
}

[[nodiscard]] inline std::uint16_t readLe16At(
    std::span<const Byte> data, std::size_t offset,
    std::string_view message = "Internal Error: readLe16At out of bounds.") {
  requireSpanRange(data, offset, 2, message);
  return static_cast<std::uint16_t>(data[offset]) |
         static_cast<std::uint16_t>(static_cast<std::uint16_t>(data[offset + 1])
                                    << 8);
}

[[nodiscard]] inline std::uint16_t readBe16At(
    std::span<const Byte> data, std::size_t offset,
    std::string_view message = "Internal Error: readBe16At out of bounds.") {
  requireSpanRange(data, offset, 2, message);
  return static_cast<std::uint16_t>(static_cast<std::uint16_t>(data[offset])
                                    << 8) |
         static_cast<std::uint16_t>(data[offset + 1]);
}

[[nodiscard]] inline std::uint32_t readLe32At(
    std::span<const Byte> data, std::size_t offset,
    std::string_view message = "Internal Error: readLe32At out of bounds.") {
  requireSpanRange(data, offset, 4, message);
  return static_cast<std::uint32_t>(data[offset]) |
         (static_cast<std::uint32_t>(data[offset + 1]) << 8) |
         (static_cast<std::uint32_t>(data[offset + 2]) << 16) |
         (static_cast<std::uint32_t>(data[offset + 3]) << 24);
}

[[nodiscard]] inline std::uint32_t readBe32At(
    std::span<const Byte> data, std::size_t offset,
    std::string_view message = "Internal Error: readBe32At out of bounds.") {
  requireSpanRange(data, offset, 4, message);
  return (static_cast<std::uint32_t>(data[offset]) << 24) |
         (static_cast<std::uint32_t>(data[offset + 1]) << 16) |
         (static_cast<std::uint32_t>(data[offset + 2]) << 8) |
         static_cast<std::uint32_t>(data[offset + 3]);
}

inline void writeLe24At(
    vBytes &data, std::size_t offset, std::uint32_t value,
    std::string_view message = "Internal Error: writeLe24At out of bounds.") {
  requireSpanRange(data, offset, 3, message);
  data[offset + 0] = static_cast<Byte>(value & 0xFF);
  data[offset + 1] = static_cast<Byte>((value >> 8) & 0xFF);
  data[offset + 2] = static_cast<Byte>((value >> 16) & 0xFF);
}

inline void writeLe32At(
    std::span<Byte> data, std::size_t offset, std::uint32_t value,
    std::string_view message = "Internal Error: writeLe32At out of bounds.") {
  requireSpanRange(data, offset, 4, message);
  data[offset + 0] = static_cast<Byte>(value & 0xFF);
  data[offset + 1] = static_cast<Byte>((value >> 8) & 0xFF);
  data[offset + 2] = static_cast<Byte>((value >> 16) & 0xFF);
  data[offset + 3] = static_cast<Byte>((value >> 24) & 0xFF);
}

inline void writeBe32At(
    std::span<Byte> data, std::size_t offset, std::uint32_t value,
    std::string_view message = "Internal Error: writeBe32At out of bounds.") {
  requireSpanRange(data, offset, 4, message);
  data[offset + 0] = static_cast<Byte>((value >> 24) & 0xFF);
  data[offset + 1] = static_cast<Byte>((value >> 16) & 0xFF);
  data[offset + 2] = static_cast<Byte>((value >> 8) & 0xFF);
  data[offset + 3] = static_cast<Byte>(value & 0xFF);
}

// Append `bytes` to `out`, growing it with an overflow-checked resize.
// `message` is the error thrown if the combined size would overflow
// std::size_t.
void appendBytes(vBytes &out, std::span<const Byte> bytes,
                 std::string_view message);

// RAII scrub of a byte buffer's contents. Wipes on destruction unless
// release()'d; wipe() scrubs early and disarms so a later free cannot double
// up. Every buffer holding payload plaintext, compressed plaintext or key
// material owns one, so a throw anywhere in the pipeline cannot release those
// bytes back to the heap unscrubbed.
class SensitiveBytesGuard {
public:
  explicit SensitiveBytesGuard(vBytes &bytes) noexcept : bytes_(&bytes) {}
  ~SensitiveBytesGuard() { wipe(); }

  SensitiveBytesGuard(const SensitiveBytesGuard &) = delete;
  SensitiveBytesGuard &operator=(const SensitiveBytesGuard &) = delete;

  void wipe() noexcept {
    if (bytes_ != nullptr && !bytes_->empty()) {
      sodium_memzero(bytes_->data(), bytes_->size());
    }
    bytes_ = nullptr;
  }

  // Drop ownership without wiping (the bytes are not sensitive, or were moved
  // into a buffer that carries its own guard).
  void release() noexcept { bytes_ = nullptr; }

private:
  vBytes *bytes_{};
};

// RAII scrub of a std::string holding sensitive text (e.g., decrypted filename).
class SensitiveStringGuard {
public:
  explicit SensitiveStringGuard(std::string &str) noexcept : str_(&str) {}
  ~SensitiveStringGuard() { wipe(); }

  SensitiveStringGuard(const SensitiveStringGuard &) = delete;
  SensitiveStringGuard &operator=(const SensitiveStringGuard &) = delete;

  void wipe() noexcept {
    if (str_ != nullptr && !str_->empty()) {
      sodium_memzero(str_->data(), str_->size());
    }
    str_ = nullptr;
  }

private:
  std::string *str_{};
};

void closeFdNoThrow(int &fd) noexcept;
void writeAllToFd(int fd, std::span<const Byte> data);
void pwriteAllToFd(int fd, std::span<const Byte> data, off_t offset);
void syncFdOrThrow(int fd, std::string_view error_prefix);

// Ignores SIGPIPE for the lifetime of this guard so a broken output pipe turns
// into a write error (allowing cleanup or terminal restoration) rather than
// terminating the process abruptly.
class SigpipeIgnoreGuard {
public:
  explicit SigpipeIgnoreGuard(const char *install_error);
  ~SigpipeIgnoreGuard();

  SigpipeIgnoreGuard(const SigpipeIgnoreGuard &) = delete;
  SigpipeIgnoreGuard &operator=(const SigpipeIgnoreGuard &) = delete;

private:
  struct sigaction old_ {};
};

// Permission bits for created files (the process umask still applies).
// Recovered payloads stay owner-only; the output image is meant to be shared.
inline constexpr mode_t PRIVATE_FILE_MODE = S_IRUSR | S_IWUSR;
inline constexpr mode_t SHARED_FILE_MODE =
    S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP | S_IROTH | S_IWOTH;

// A new output file in the current directory that has no name until publish().
//
// Where the filesystem supports O_TMPFILE the file is unnamed: if the process
// is interrupted or killed before publish() (Ctrl-C mid-write included, which
// no destructor sees), the kernel discards it, so a partially recovered secret
// is never left on disk. Otherwise it is staged inside a private 0700 directory
// (".wbpdv_stage_NNNNNN/data") that is removed on publish and unwind.
class OutputFile {
public:
  [[nodiscard]] static OutputFile create(mode_t mode);
#ifdef WBPDV_TESTING
  [[nodiscard]] static OutputFile createForTest(mode_t mode,
                                                bool force_fallback);
#endif

  OutputFile(OutputFile &&) = delete;
  OutputFile &operator=(OutputFile &&) = delete;
  OutputFile(const OutputFile &) = delete;
  OutputFile &operator=(const OutputFile &) = delete;
  ~OutputFile();

  [[nodiscard]] int fd() const noexcept { return fd_; }
  // Links or renames the file to `name`, never replacing an existing entry.
  // Returns false when `name` is taken so the caller can try another; other
  // failures throw. Sync the data first: publishing is the commit.
  [[nodiscard]] bool publish(const fs::path &name);
  // Publishes under a random "<prefix>NNNNNN<suffix>" name and returns it.
  [[nodiscard]] fs::path publishUnique(std::string_view prefix,
                                       std::string_view suffix);

private:
  [[nodiscard]] static OutputFile createImpl(mode_t mode, bool force_fallback);

  OutputFile(int fd, int stage_dir_fd, fs::path stage_dir_path) noexcept
      : fd_(fd), stage_dir_fd_(stage_dir_fd),
        stage_dir_path_(std::move(stage_dir_path)) {}

  void cleanupStageDirNoThrow() noexcept;

  int fd_{-1};
  int stage_dir_fd_{-1};      // >= 0 only for private-dir fallback staging
  fs::path stage_dir_path_{}; // empty for an unnamed O_TMPFILE file
  bool published_{false};
};
