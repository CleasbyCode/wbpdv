#pragma once

// ---------------------------------------------------------------------------
// Platform + toolchain floor. wbpdv is Linux-only (renameat2, fdatasync, etc.)
// and is distributed as source built by each user, so fail early with a clear
// message rather than a wall of template errors when the compiler is too old.
// Features that set the compiler floor:
//   - std::print / std::println          (GCC 14, Clang 18 + libc++ 18)
//   - std::format, std::ranges, [[assume]] (GCC 13+ / Clang 19)
//   - std::out_ptr                       (libstdc++ 14, libc++ 19)
//   - std::views::zip                    (libstdc++ 13; not in libc++ 18)
//   - static operator(), static lambdas, uz literals (GCC 13, Clang 16)
// A matching C++23 standard library is required. Clang builds must therefore
// use libstdc++ 14+.
// ---------------------------------------------------------------------------
#ifndef __linux__
#  error "wbpdv is a Linux-only tool (requires renameat2 and Linux-specific I/O)."
#endif
#if defined(__GNUC__) && !defined(__clang__) && __GNUC__ < 14
#  error "wbpdv requires GCC >= 14 (for std::print/std::format). Please upgrade your compiler."
#elif defined(__clang__) && __clang_major__ < 18
#  error "wbpdv requires Clang >= 18 with libstdc++ 14+. Please upgrade your compiler."
#endif

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <new>
#include <sodium.h>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

static_assert(sizeof(std::size_t) >= 8,
              "wbpdv requires a 64-bit platform.");

namespace fs = std::filesystem;

using Byte = std::uint8_t;

// Byte buffers in this tool are normally filled by syscalls or codecs
// immediately after allocation; default-initializing avoids redundant zeroing.
template <class T> struct DefaultInitAllocator : std::allocator<T> {
  using value_type = T;

  DefaultInitAllocator() noexcept = default;

  template <class U>
  DefaultInitAllocator(const DefaultInitAllocator<U> &) noexcept {}

  // The only reason this allocator exists: value-initialization becomes
  // default-initialization, so resize()/construction skip zeroing buffers the
  // very next syscall or codec call overwrites in full. Every other operation
  // (rebind, constructing with arguments) falls through to the
  // allocator_traits defaults, which do exactly the right thing.
  template <class U>
  void construct(U *ptr) noexcept(std::is_nothrow_default_constructible_v<U>) {
    ::new (static_cast<void *>(ptr)) U;
  }
};

template <class T, class U>
inline bool operator==(const DefaultInitAllocator<T> &,
                       const DefaultInitAllocator<U> &) noexcept {
  return true;
}

using vBytes = std::vector<Byte, DefaultInitAllocator<Byte>>;
using Key = std::array<Byte, crypto_secretstream_xchacha20poly1305_KEYBYTES>;
using Salt = std::array<Byte, crypto_pwhash_SALTBYTES>;

// Best-effort page-reference-counted memory locking for small, particularly
// sensitive objects (derived keys, secretstream state, recovery KEY).
//
// Linux mlock()/munlock() operate at page granularity and are not reference
// counted: unlocking one stack/heap object directly would release the page
// for every other live sensitive object sharing that page. The internal lock
// registry counts active locks per page, calling sodium_mlock() on the 0 -> 1
// transition and munlock() + MADV_DODUMP only on the 1 -> 0 transition. Every
// ScopedMlock always wipes its exact byte range with sodium_memzero() on
// release regardless of whether OS RLIMIT_MEMLOCK allowed page locking.
namespace detail {
[[nodiscard]] bool acquirePageLocks(void *ptr, std::size_t len) noexcept;
void releasePageLocks(void *ptr, std::size_t len) noexcept;
} // namespace detail

class ScopedMlock {
public:
  ScopedMlock(void *ptr, std::size_t len) noexcept : ptr_(ptr), len_(len) {
    if (ptr_ != nullptr && len_ > 0) {
      locked_ = detail::acquirePageLocks(ptr_, len_);
    }
  }
  ScopedMlock(const ScopedMlock &) = delete;
  ScopedMlock &operator=(const ScopedMlock &) = delete;
  ScopedMlock(ScopedMlock &&) = delete;
  ScopedMlock &operator=(ScopedMlock &&) = delete;

  ~ScopedMlock() { unlockAndWipe(); }

  void unlockAndWipe() noexcept {
    if (ptr_ == nullptr) {
      return;
    }
    if (len_ > 0) {
      sodium_memzero(ptr_, len_);
    }
    if (locked_) {
      detail::releasePageLocks(ptr_, len_);
      locked_ = false;
    }
    ptr_ = nullptr;
    len_ = 0;
  }

  [[nodiscard]] bool isLocked() const noexcept { return locked_; }

private:
  void *ptr_{nullptr};
  std::size_t len_{0};
  bool locked_{false};
};

// The secret a payload is recovered with: a 128-bit recovery KEY (wbpdv 4.0
// and later) or, for older images, a numeric PIN of up to 64 bits. It has
// exactly one home: it is filled in place by reference, is neither copyable nor
// movable, is page-locked when OS limits permit, and is scrubbed when that home
// goes out of scope.
struct RecoveryPin {
  static constexpr std::size_t KEY_BYTES = 16;
  enum class Kind : Byte { none, legacy_pin, key128 };

  Kind kind{Kind::none};
  std::uint64_t legacy_value{};
  std::array<Byte, KEY_BYTES> key{};
  ScopedMlock mlock_legacy_{&legacy_value, sizeof(legacy_value)};
  ScopedMlock mlock_key_{key.data(), key.size()};

  RecoveryPin() = default;
  RecoveryPin(const RecoveryPin &) = delete;
  RecoveryPin &operator=(const RecoveryPin &) = delete;
  RecoveryPin(RecoveryPin &&) = delete;
  RecoveryPin &operator=(RecoveryPin &&) = delete;
  ~RecoveryPin() = default;

  void clear() noexcept {
    kind = Kind::none;
    sodium_memzero(&legacy_value, sizeof(legacy_value));
    sodium_memzero(key.data(), key.size());
  }
  [[nodiscard]] bool isKey() const noexcept { return kind == Kind::key128; }
};

// Which word the recovery prompt and its errors use. Every wbpdv image records
// whether it takes a KEY (4.0+) or a PIN (older).
enum class PinPrompt : Byte { key, pin };

[[nodiscard]] constexpr const char *pinPromptWord(PinPrompt prompt) noexcept {
  return prompt == PinPrompt::key ? "KEY" : "PIN";
}

inline constexpr std::size_t MIN_WEBP_FILE_SIZE = 30;
inline constexpr std::size_t MAX_COVER_IMAGE_FILE_SIZE = 20uz * 1024 * 1024;
inline constexpr std::size_t MAX_PROGRAM_FILE_SIZE = 1uz * 1024 * 1024 * 1024;
// Bluesky rejects images above exactly 40,000,000 pixels. Keep concealment's
// decode guard at the same limit so an image accepted here is not later
// rejected by the required posting helper.
inline constexpr std::size_t MAX_COVER_IMAGE_PIXELS = 40'000'000;
inline constexpr std::size_t MAX_BLUESKY_UPLOAD_SIZE = 2'000'000;

enum class Mode : Byte { conceal, recover };
enum class Option : Byte { None, Bluesky };

enum class FileTypeCheck : Byte {
  cover_image = 1,
  embedded_image = 2,
  data_file = 3
};
