#include "io_utils.h"
#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <format>
#include <iostream>
#include <linux/fs.h>
#include <mutex>
#include <optional>
#include <print>
#include <ranges>
#include <stdexcept>
#include <string>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <system_error>
#include <unistd.h>
#include <unordered_map>
#include <utility>
namespace {

struct ScopedFd {
  int fd{-1};

  explicit ScopedFd(int file_descriptor) noexcept : fd(file_descriptor) {}
  ~ScopedFd() { closeNoThrow(); }

  ScopedFd(const ScopedFd &) = delete;
  ScopedFd &operator=(const ScopedFd &) = delete;

  [[nodiscard]] int get() const noexcept { return fd; }
  void closeNoThrow() noexcept { closeFdNoThrow(fd); }
};

[[nodiscard]] bool isImageType(FileTypeCheck file_type) {
  return file_type == FileTypeCheck::cover_image ||
         file_type == FileTypeCheck::embedded_image;
}

// Best-effort close of a committed output descriptor. Returns an empty string
// on success (or EINTR), or a reason on failure.
[[nodiscard]] std::string tryCloseFd(int &fd) {
  if (fd < 0) {
    return {};
  }
  const int rc = ::close(fd);
  const int saved_errno = errno;
  fd = -1;
  if (rc == 0 || saved_errno == EINTR) {
    return {};
  }
  const std::error_code ec(saved_errno, std::generic_category());
  return std::format("failed to close output file: {}", ec.message());
}

// Best-effort durability of the new directory entry. Returns an empty string
// on success, or a reason if the directory could not be opened or synced.
[[nodiscard]] std::string trySyncCurrentDirectory() {
  int opened_fd = -1;
  do {
    opened_fd = ::open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  } while (opened_fd < 0 && errno == EINTR);
  ScopedFd dir_fd(opened_fd);
  if (dir_fd.get() < 0) {
    const std::error_code ec(errno, std::generic_category());
    return std::format("failed to open output directory for sync: {}",
                       ec.message());
  }
  int sync_rc = -1;
  do {
    sync_rc = ::fsync(dir_fd.get());
  } while (sync_rc != 0 && errno == EINTR);
  if (sync_rc != 0) {
    const std::error_code ec(errno, std::generic_category());
    return std::format("failed to sync output directory: {}", ec.message());
  }
  return {};
}

// Six-digit random name. O_EXCL / link / RENAME_NOREPLACE is what makes the
// name safe; the randomness only keeps collisions rare.
[[nodiscard]] fs::path randomName(std::string_view prefix,
                                  std::string_view suffix) {
  return std::format("{}{}{}", prefix, 100000 + randombytes_uniform(900000),
                     suffix);
}

constexpr const char *CORRUPT_RIFF_ERROR =
    "Image File Error: Invalid or corrupt WEBP container.";
constexpr auto RIFF_TAG = std::to_array<Byte>({'R', 'I', 'F', 'F'});
constexpr auto WEBP_TAG = std::to_array<Byte>({'W', 'E', 'B', 'P'});

// Blacklist: path separators, the Windows-reserved set, control bytes and DEL.
// Everything else (spaces, '+', '#', non-ASCII bytes >= 0x80, ...) is allowed,
// matching the jdvrif family so the implementations accept/reject the same
// embedded filenames and stay mutually recoverable.
[[nodiscard]] bool isValidFilenameChar(unsigned char c) {
  switch (c) {
  case '/':
  case '\\':
  case ':':
  case '*':
  case '?':
  case '"':
  case '<':
  case '>':
  case '|':
    return false;
  default:
    return c >= 0x20 && c != 0x7F;
  }
}

// Decodes the UTF-8 sequence at fn[i], returning its code point and advancing
// i past it, or nullopt for a malformed, overlong or surrogate sequence.
[[nodiscard]] std::optional<char32_t> decodeUtf8(std::string_view fn,
                                                 std::size_t &i) {
  const auto lead = static_cast<unsigned char>(fn[i]);
  std::size_t length = 0;
  char32_t cp = 0;
  if (lead < 0x80) {
    ++i;
    return lead;
  }
  if (lead >= 0xC2 && lead <= 0xDF) {
    length = 2;
    cp = lead & 0x1FU;
  } else if (lead >= 0xE0 && lead <= 0xEF) {
    length = 3;
    cp = lead & 0x0FU;
  } else if (lead >= 0xF0 && lead <= 0xF4) {
    length = 4;
    cp = lead & 0x07U;
  } else {
    return std::nullopt;
  }
  if (fn.size() - i < length) {
    return std::nullopt;
  }
  for (std::size_t k = 1; k < length; ++k) {
    const auto cont = static_cast<unsigned char>(fn[i + k]);
    if ((cont & 0xC0U) != 0x80U) {
      return std::nullopt;
    }
    cp = (cp << 6) | (cont & 0x3FU);
  }
  constexpr std::array<char32_t, 5> MIN_FOR_LENGTH{0, 0, 0x80, 0x800, 0x10000};
  if (cp < MIN_FOR_LENGTH[length] || cp > 0x10FFFF ||
      (cp >= 0xD800 && cp <= 0xDFFF)) {
    return std::nullopt;
  }
  i += length;
  return cp;
}

// C1 controls can be interpreted by terminals (U+009B is CSI), and bidi
// controls can visually reorder a name ("invoice<RLO>fdp.exe" displays as
// "invoiceexe.pdf"), so neither may appear in an embedded filename.
[[nodiscard]] bool isDisallowedCodePoint(char32_t cp) {
  return (cp >= 0x80 && cp <= 0x9F) || cp == 0x061C || cp == 0x200E ||
         cp == 0x200F || (cp >= 0x202A && cp <= 0x202E) ||
         (cp >= 0x2066 && cp <= 0x2069);
}

} // namespace

namespace detail {

namespace {

[[nodiscard]] std::size_t osPageSize() noexcept {
  static const std::size_t cached = []() noexcept -> std::size_t {
    const long sz = ::sysconf(_SC_PAGESIZE);
    return (sz > 0) ? static_cast<std::size_t>(sz) : 4096uz;
  }();
  return cached;
}

struct PageLockRegistry {
  std::mutex mu;
  std::unordered_map<std::uintptr_t, std::size_t> counts;
};

#ifdef WBPDV_TESTING
thread_local std::size_t g_page_lock_alloc_fail_countdown = 0;
#endif

PageLockRegistry &pageLockRegistry() noexcept {
  static PageLockRegistry registry;
  return registry;
}

[[nodiscard]] bool computePageRange(void *ptr, std::size_t len,
                                    std::uintptr_t &first_page,
                                    std::uintptr_t &last_page,
                                    std::size_t &page_size) noexcept {
  if (ptr == nullptr || len == 0) {
    return false;
  }
  page_size = osPageSize();
  const auto start = reinterpret_cast<std::uintptr_t>(ptr);
  if (len - 1 > std::numeric_limits<std::uintptr_t>::max() - start) {
    return false;
  }
  const std::uintptr_t end_inclusive = start + (len - 1);
  const std::uintptr_t mask = ~static_cast<std::uintptr_t>(page_size - 1);
  first_page = start & mask;
  last_page = end_inclusive & mask;
  return true;
}

void unlockSinglePage(std::uintptr_t page, std::size_t page_size) noexcept {
  void *const addr = reinterpret_cast<void *>(page);
#ifdef MADV_DODUMP
  (void)::madvise(addr, page_size, MADV_DODUMP);
#endif
  (void)::munlock(addr, page_size);
}

void rollbackPageLocks(PageLockRegistry &reg, std::uintptr_t first_page,
                       std::uintptr_t end_exclusive,
                       std::size_t page_size) noexcept {
  std::uintptr_t rb = first_page;
  while (rb != end_exclusive) {
    auto rit = reg.counts.find(rb);
    if (rit != reg.counts.end()) {
      if (rit->second <= 1) {
        reg.counts.erase(rit);
        unlockSinglePage(rb, page_size);
      } else {
        --rit->second;
      }
    }
    rb += page_size;
  }
}

} // namespace

#ifdef WBPDV_TESTING
void setPageLockAllocFailCountdownForTest(std::size_t countdown) noexcept {
  g_page_lock_alloc_fail_countdown = countdown;
}
#endif

bool acquirePageLocks(void *ptr, std::size_t len) noexcept {
  std::uintptr_t first_page = 0;
  std::uintptr_t last_page = 0;
  std::size_t page_size = 0;
  if (!computePageRange(ptr, len, first_page, last_page, page_size)) {
    return false;
  }
  auto &reg = pageLockRegistry();
  std::lock_guard<std::mutex> lock(reg.mu);
  std::uintptr_t current = first_page;
  try {
    while (true) {
      auto it = reg.counts.find(current);
      if (it == reg.counts.end()) {
#ifdef WBPDV_TESTING
        if (g_page_lock_alloc_fail_countdown != 0 &&
            --g_page_lock_alloc_fail_countdown == 0) {
          throw std::bad_alloc();
        }
#endif
        // Allocate and insert the registry slot BEFORE calling sodium_mlock():
        // if insertion throws std::bad_alloc, `current` has not been locked yet,
        // and rollback of [first_page, current) leaves zero leaked page locks.
        auto [inserted_it, inserted] = reg.counts.emplace(current, 0uz);
        (void)inserted;
        if (sodium_mlock(reinterpret_cast<void *>(current), page_size) != 0) {
          reg.counts.erase(inserted_it);
          rollbackPageLocks(reg, first_page, current, page_size);
          return false;
        }
        inserted_it->second = 1uz;
      } else {
        ++it->second;
      }
      if (current == last_page) {
        return true;
      }
      current += page_size;
    }
  } catch (...) {
    rollbackPageLocks(reg, first_page, current, page_size);
    return false;
  }
}

void releasePageLocks(void *ptr, std::size_t len) noexcept {
  std::uintptr_t first_page = 0;
  std::uintptr_t last_page = 0;
  std::size_t page_size = 0;
  if (!computePageRange(ptr, len, first_page, last_page, page_size)) {
    return;
  }
  auto &reg = pageLockRegistry();
  std::lock_guard<std::mutex> lock(reg.mu);
  std::uintptr_t current = first_page;
  while (true) {
    auto it = reg.counts.find(current);
    if (it != reg.counts.end()) {
      if (--it->second == 0) {
        reg.counts.erase(it);
        unlockSinglePage(current, page_size);
      }
    }
    if (current == last_page) {
      break;
    }
    current += page_size;
  }
}

} // namespace detail

void hardenProcessMemory() noexcept {
  constexpr rlimit zero_core{0, 0};
  if (::setrlimit(RLIMIT_CORE, &zero_core) != 0) {
    const std::error_code ec(errno, std::generic_category());
    try {
      std::println(std::cerr,
                   "Warning: Failed to disable core dumps (RLIMIT_CORE): {}.",
                   ec.message());
    } catch (...) {
    }
  }
  if (::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
    const std::error_code ec(errno, std::generic_category());
    try {
      std::println(
          std::cerr,
          "Warning: Failed to disable process dumpability (PR_SET_DUMPABLE): {}.",
          ec.message());
    } catch (...) {
    }
  }
}

std::string sanitizeForDiagnostic(std::string_view input, std::size_t max_len) {
  std::string out;
  out.reserve(std::min<std::size_t>(input.size(), max_len));
  bool truncated = false;
  auto append_bounded = [&](std::string_view piece) {
    if (out.size() + piece.size() > max_len) {
      truncated = true;
      return false;
    }
    out.append(piece);
    return true;
  };

  for (std::size_t i = 0; i < input.size();) {
    const std::size_t start = i;
    const auto cp = decodeUtf8(input, i);
    if (!cp) {
      const auto raw = static_cast<unsigned char>(input[start]);
      i = start + 1;
      if (!append_bounded(std::format("\\x{:02x}", raw))) {
        break;
      }
      continue;
    }
    if (*cp < 0x20 || *cp == 0x7F) {
      if (!append_bounded(std::format("\\x{:02x}", static_cast<unsigned>(*cp)))) {
        break;
      }
      continue;
    }
    if (isDisallowedCodePoint(*cp)) {
      if (!append_bounded(
              std::format("\\u{{{:04x}}}", static_cast<unsigned>(*cp)))) {
        break;
      }
      continue;
    }
    if (!append_bounded(input.substr(start, i - start))) {
      break;
    }
  }
  if (truncated) {
    out.append("...");
  }
  return out;
}

bool hasValidFilename(const fs::path &p) {
  const std::string fn = p.filename().string();
  return !fn.empty() && std::ranges::all_of(fn, isValidFilenameChar);
}

const char *embeddedFilenameProblem(const fs::path &p) {
  const std::string fn = p.filename().string();
  if (fn.empty()) {
    return "the name is empty";
  }
  if (!std::ranges::all_of(fn, isValidFilenameChar)) {
    return "it contains one of / \\ : * ? \" < > | or a control character";
  }
  for (std::size_t i = 0; i < fn.size();) {
    const auto cp = decodeUtf8(fn, i);
    if (!cp) {
      return "it is not valid UTF-8";
    }
    if (isDisallowedCodePoint(*cp)) {
      return "it contains a Unicode control or bidirectional-override "
             "character";
    }
  }
  if (fn == "." || fn == "..") {
    return "\".\" and \"..\" are reserved names";
  }
  if (fn.front() == '.') {
    return "it begins with '.'";
  }
  if (fn.front() == '-') {
    return "it begins with '-'";
  }
  if (fn.back() == ' ') {
    return "it ends with a space";
  }
  if (fn.back() == '.') {
    return "it ends with '.'";
  }
  return nullptr;
}

bool hasSafeEmbeddedFilename(const fs::path &p) {
  return embeddedFilenameProblem(p) == nullptr;
}

bool hasFileExtension(const fs::path &p, std::string_view ext) {
  auto e = p.extension().string();
  std::ranges::transform(e, e.begin(), [](unsigned char c) static {
    return static_cast<char>(std::tolower(c));
  });
  return e == ext;
}

void appendBytes(vBytes &out, std::span<const Byte> bytes,
                 std::string_view message) {
  if (bytes.empty()) {
    return;
  }
  const std::size_t base = out.size();
  const std::size_t final_size = checkedAddSize(base, bytes.size(), message);
  out.resize(final_size);
  std::memcpy(out.data() + static_cast<std::ptrdiff_t>(base), bytes.data(),
              bytes.size());
}

OpenedInputFile OpenedInputFile::open(const fs::path &path,
                                      FileTypeCheck file_type) {
  if (!hasValidFilename(path)) {
    throw std::runtime_error(
        "Invalid Input Error: Unsupported characters in filename arguments.");
  }
  // Every check below runs on the opened fd, so nothing can swap the file
  // between a check and the read. Deliberately no O_NOFOLLOW: the user named
  // this path, so a symlink to their cover image or payload is the intended
  // target (output files, which this tool creates, do keep O_NOFOLLOW).
  // O_NONBLOCK keeps a FIFO from blocking the open (fstat then rejects it; it
  // has no effect on regular-file reads) and O_NOCTTY keeps a named terminal
  // device from becoming our controlling terminal.
  ScopedFd fd(::open(path.c_str(),
                     O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY));
  struct stat st{};
  if (fd.get() < 0 && errno != ENOENT && errno != ENOTDIR) {
    const std::error_code ec(errno, std::generic_category());
    throw std::runtime_error(
        std::format("Failed to open file: {} ({})",
                    sanitizeForDiagnostic(path.string()), ec.message()));
  }
  if (fd.get() < 0 || ::fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode)) {
    throw std::runtime_error(
        std::format("Error: File \"{}\" not found or not a regular file.",
                    sanitizeForDiagnostic(path.string())));
  }
  const auto file_size = static_cast<std::size_t>(st.st_size);
  if (file_size == 0) {
    throw std::runtime_error("Error: File is empty.");
  }
  if (isImageType(file_type)) {
    if (!hasFileExtension(path, ".webp")) {
      throw std::runtime_error("File Type Error: Invalid image extension. Only "
                               "expecting \".webp\".");
    }
    if (file_type == FileTypeCheck::cover_image) {
      if (MIN_WEBP_FILE_SIZE > file_size) {
        throw std::runtime_error("File Error: Invalid image file size.");
      }
      if (file_size > MAX_COVER_IMAGE_FILE_SIZE) {
        throw std::runtime_error(
            "Image File Error: Cover image file exceeds maximum size limit.");
      }
    }
  }
  if (file_size > MAX_PROGRAM_FILE_SIZE) {
    throw std::runtime_error("Error: File exceeds program size limit.");
  }
  return OpenedInputFile(std::exchange(fd.fd, -1), file_size);
}

OpenedInputFile::~OpenedInputFile() { closeFdNoThrow(fd_); }

std::size_t OpenedInputFile::readChunk(std::span<Byte> dest,
                                       const fs::path &path) {
  while (true) {
    const ssize_t rc = ::read(
        fd_, dest.data(),
        std::min<std::size_t>(dest.size(), 1uz << 30));
    if (rc >= 0) {
      return static_cast<std::size_t>(rc);
    }
    if (errno != EINTR) {
      const std::error_code ec(errno, std::generic_category());
      throw std::runtime_error(
          std::format("Failed to read file: {} ({})",
                      sanitizeForDiagnostic(path.string()), ec.message()));
    }
  }
}

void OpenedInputFile::verifyAtEof(std::size_t total_read,
                                  const fs::path &path) {
  Byte trailing{};
  if (total_read != size_ ||
      readChunk(std::span<Byte>(&trailing, 1), path) != 0) {
    throw std::runtime_error(
        std::format("Failed to read file: {} (file changed while reading)",
                    sanitizeForDiagnostic(path.string())));
  }
}

vBytes OpenedInputFile::readAll(const fs::path &path) {
  vBytes vec(size_);
  // Wipe on every exit except a successful return so a failed payload read
  // does not leave plaintext residue on the heap.
  SensitiveBytesGuard wipe_guard(vec);

  std::size_t read_total = 0;
  while (read_total < size_) {
    const std::size_t rc = readChunk(
        std::span<Byte>(vec.data() + read_total, size_ - read_total), path);
    if (rc == 0) {
      break;
    }
    read_total += rc;
  }
  verifyAtEof(read_total, path);
  closeFdNoThrow(fd_);
  wipe_guard.release();
  return vec;
}

vBytes readFile(const fs::path &path, FileTypeCheck file_type) {
  OpenedInputFile file = OpenedInputFile::open(path, file_type);
  return file.readAll(path);
}

void closeFdNoThrow(int &fd) noexcept {
  if (fd < 0) {
    return;
  }
  ::close(fd);
  fd = -1;
}

namespace {

template <class WriteFn>
void writeAllLoop(std::span<const Byte> data, std::string_view error_prefix,
                  WriteFn &&write_once) {
  std::size_t written = 0;
  while (written < data.size()) {
    const std::size_t remaining = data.size() - written;
    const std::size_t chunk_size = std::min<std::size_t>(
        remaining,
        static_cast<std::size_t>(std::numeric_limits<ssize_t>::max()));
    const ssize_t rc = write_once(
        data.data() + static_cast<std::ptrdiff_t>(written), chunk_size,
        written);
    if (rc < 0) {
      if (errno == EINTR) {
        continue;
      }
      const std::error_code ec(errno, std::generic_category());
      throw std::runtime_error(std::format("{}: {}", error_prefix, ec.message()));
    }
    if (rc == 0) {
      throw std::runtime_error(std::format("{}.", error_prefix));
    }
    written += static_cast<std::size_t>(rc);
  }
}

} // namespace

void writeAllToFd(int fd, std::span<const Byte> data) {
  writeAllLoop(data, "Write Error: Failed to write complete output file",
               [fd](const Byte *buf, std::size_t n, std::size_t /*written*/) {
                 return ::write(fd, buf, n);
               });
}

void pwriteAllToFd(int fd, std::span<const Byte> data, off_t offset) {
  writeAllLoop(
      data, "Write Error: Failed to update output file header",
      [fd, offset](const Byte *buf, std::size_t n, std::size_t written) {
        return ::pwrite(fd, buf, n, offset + static_cast<off_t>(written));
      });
}

void syncFdOrThrow(int fd, std::string_view error_prefix) {
  int rc = -1;
  do {
    rc = ::fdatasync(fd);
  } while (rc != 0 && errno == EINTR);
  if (rc != 0) {
    const std::error_code ec(errno, std::generic_category());
    throw std::runtime_error(std::format("{}{}", error_prefix, ec.message()));
  }
}

SigpipeIgnoreGuard::SigpipeIgnoreGuard(const char *install_error) {
  struct sigaction ignore {};
  ignore.sa_handler = SIG_IGN;
  (void)sigemptyset(&ignore.sa_mask);
  if (::sigaction(SIGPIPE, &ignore, &old_) != 0) {
    throw std::runtime_error(install_error);
  }
}

SigpipeIgnoreGuard::~SigpipeIgnoreGuard() {
  (void)::sigaction(SIGPIPE, &old_, nullptr);
}

OutputFile OutputFile::create(mode_t mode) {
  return createImpl(mode, /*force_fallback=*/false);
}

#ifdef WBPDV_TESTING
OutputFile OutputFile::createForTest(mode_t mode, bool force_fallback) {
  return createImpl(mode, force_fallback);
}
#endif

OutputFile OutputFile::createImpl(mode_t mode, bool force_fallback) {
  if (!force_fallback) {
    const int fd = ::open(".", O_TMPFILE | O_WRONLY | O_CLOEXEC, mode);
    if (fd >= 0) {
      return OutputFile(fd, -1, {});
    }
    // EOPNOTSUPP: this filesystem has no O_TMPFILE. EISDIR: a pre-3.11 kernel
    // that does not know the flag and saw only its O_DIRECTORY bit.
    if (errno != EOPNOTSUPP && errno != EISDIR) {
      const std::error_code ec(errno, std::generic_category());
      throw std::runtime_error(std::format(
          "Write Error: Unable to create output file: {}", ec.message()));
    }
  }
  // Portable fallback: isolate the staged file inside a private 0700 directory
  // so other users in a shared directory cannot inspect or race the staged
  // entry before publish().
  constexpr std::size_t MAX_ATTEMPTS = 1024;
  for (std::size_t i = 0; i < MAX_ATTEMPTS; ++i) {
    fs::path dir_candidate = randomName(".wbpdv_stage_", "");
    if (::mkdir(dir_candidate.c_str(), S_IRWXU) != 0) {
      if (errno == EEXIST) {
        continue;
      }
      const std::error_code ec(errno, std::generic_category());
      throw std::runtime_error(std::format(
          "Write Error: Unable to create temporary staging directory: {}",
          ec.message()));
    }
    ScopedFd dir_fd(::open(
        dir_candidate.c_str(),
        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    if (dir_fd.get() < 0) {
      const std::error_code ec(errno, std::generic_category());
      (void)::rmdir(dir_candidate.c_str());
      throw std::runtime_error(std::format(
          "Write Error: Unable to open temporary staging directory: {}",
          ec.message()));
    }
    const int staged_fd =
        ::openat(dir_fd.get(), "data",
                 O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, mode);
    if (staged_fd >= 0) {
      return OutputFile(staged_fd, std::exchange(dir_fd.fd, -1),
                        std::move(dir_candidate));
    }
    const std::error_code ec(errno, std::generic_category());
    dir_fd.closeNoThrow();
    (void)::rmdir(dir_candidate.c_str());
    throw std::runtime_error(std::format(
        "Write Error: Unable to create output file: {}", ec.message()));
  }
  throw std::runtime_error(
      "Write Error: Unable to allocate a temporary output filename.");
}

void OutputFile::cleanupStageDirNoThrow() noexcept {
  if (stage_dir_fd_ >= 0) {
    if (!published_) {
      (void)::unlinkat(stage_dir_fd_, "data", 0);
    }
    closeFdNoThrow(stage_dir_fd_);
  }
  if (!stage_dir_path_.empty()) {
    (void)::rmdir(stage_dir_path_.c_str());
    stage_dir_path_.clear();
  }
}

OutputFile::~OutputFile() {
  closeFdNoThrow(fd_);
  cleanupStageDirNoThrow();
}

bool OutputFile::publish(const fs::path &name) {
  int rc = 0;
  if (stage_dir_fd_ < 0) {
    // Give the unnamed inode its first name. link() never replaces an entry,
    // so this is as race-free as RENAME_NOREPLACE. The /proc route needs no
    // privilege; AT_EMPTY_PATH covers a system without /proc mounted.
    const std::string proc_path = std::format("/proc/self/fd/{}", fd_);
    rc = ::linkat(AT_FDCWD, proc_path.c_str(), AT_FDCWD, name.c_str(),
                  AT_SYMLINK_FOLLOW);
    if (rc != 0 && errno == ENOENT) {
      rc = ::linkat(fd_, "", AT_FDCWD, name.c_str(), AT_EMPTY_PATH);
    }
  } else {
    rc = static_cast<int>(::syscall(SYS_renameat2, stage_dir_fd_, "data",
                                    AT_FDCWD, name.c_str(), RENAME_NOREPLACE));
  }
  if (rc != 0) {
    if (errno == EEXIST) {
      return false;
    }
    const std::error_code ec(errno, std::generic_category());
    throw std::runtime_error(std::format(
        "Write Error: Failed to publish output file: {}", ec.message()));
  }
  published_ = true;
  // The data was synced before publishing and the new name is the commit, so
  // nothing after this point may undo it: report a failure to close or to
  // sync the directory entry as a warning, never as an error.
  if (const std::string close_error = tryCloseFd(fd_); !close_error.empty()) {
    std::println(std::cerr, "Warning: Output file was committed, but {}.",
                 close_error);
  }
  cleanupStageDirNoThrow();
  if (const std::string sync_error = trySyncCurrentDirectory();
      !sync_error.empty()) {
    std::println(std::cerr, "Warning: Output file was committed, but {}.",
                 sync_error);
  }
  return true;
}

fs::path OutputFile::publishUnique(std::string_view prefix,
                                   std::string_view suffix) {
  constexpr std::size_t MAX_ATTEMPTS = 2048;
  for (std::size_t i = 0; i < MAX_ATTEMPTS; ++i) {
    fs::path candidate = randomName(prefix, suffix);
    if (publish(candidate)) {
      return candidate;
    }
  }
  throw std::runtime_error("Write Error: Unable to allocate output filename.");
}

std::span<const Byte> parseRiffWebP(std::span<const Byte> file) {
  requireSpanRange(file, 0, 12, CORRUPT_RIFF_ERROR);
  if (!std::ranges::equal(file.first(4), RIFF_TAG) ||
      !std::ranges::equal(file.subspan(8, 4), WEBP_TAG)) {
    throw std::runtime_error("Error: Not a valid WEBP image.");
  }
  const std::size_t riff_total_size =
      8 + static_cast<std::size_t>(readLe32At(file, 4));
  if (riff_total_size < 12 || !spanHasRange(file, 0, riff_total_size)) {
    throw std::runtime_error(CORRUPT_RIFF_ERROR);
  }
  return file.first(riff_total_size);
}

std::optional<RiffChunk> RiffChunkCursor::next() {
  if (offset_ >= riff_file_.size()) {
    return std::nullopt;
  }
  requireSpanRange(riff_file_, offset_, 8, CORRUPT_RIFF_ERROR);
  // 64-bit size_t: offset_ + 8 + a u32 size + 1 cannot overflow.
  const std::size_t data_size = readLe32At(riff_file_, offset_ + 4);
  const std::size_t data_offset = offset_ + 8;
  std::size_t padded_size = data_size + (data_size & 1U);
  if (!spanHasRange(riff_file_, data_offset, padded_size)) {
    // Some muxers omit the pad byte after an odd-sized final chunk. Accept
    // exactly that case; any other overrun is corruption.
    if (padded_size == data_size ||
        data_offset + data_size != riff_file_.size()) {
      throw std::runtime_error(CORRUPT_RIFF_ERROR);
    }
    padded_size = data_size;
  }
  const RiffChunk chunk{riff_file_.subspan(offset_, 4),
                        riff_file_.subspan(data_offset, data_size),
                        riff_file_.subspan(offset_, 8 + padded_size)};
  offset_ = data_offset + padded_size;
  return chunk;
}
