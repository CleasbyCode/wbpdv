#pragma once

#include "common.h"

#include <functional>
#include <span>

class OpenedInputFile;

// Inputs at or below this size are deflated in a single whole-buffer libdeflate
// call; larger standard-mode inputs stream incrementally to bound peak RSS.
inline constexpr std::size_t LIBDEFLATE_WHOLE_BUFFER_LIMIT =
    512uz * 1024 * 1024;

void zlibDeflate(vBytes &data_vec,
                 std::size_t max_output_size = MAX_PROGRAM_FILE_SIZE,
                 bool allow_store_only = true);
[[nodiscard]] bool storedZlibFits(std::size_t input_size,
                                  std::size_t max_output_size) noexcept;
[[nodiscard]] bool looksIncompressibleFd(int fd, std::size_t file_size);
void streamStoredZlibFromFile(
    OpenedInputFile &file, const fs::path &path, std::size_t max_output_size,
    const std::function<void(std::span<const Byte>)> &sink);
void streamDeflateZlibFromFile(
    OpenedInputFile &file, const fs::path &path, std::size_t max_output_size,
    const std::function<void(std::span<const Byte>)> &sink);
// Inflates a single zlib stream directly into `fd` (capped at
// MAX_PROGRAM_FILE_SIZE) and returns the number of bytes written.
[[nodiscard]] std::size_t zlibInflateToFd(std::span<const Byte> compressed,
                                          int fd);
