#pragma once

#include "common.h"

// Computes and validates the exact standard-mode RIFF size before a potentially
// large output allocation. `iccp_needs_padding` is true when the ICCP payload
// has an odd length and therefore takes a RIFF pad byte. Exposed so boundary
// behavior can be unit-tested with sizes alone.
[[nodiscard]] std::size_t
checkedStandardOutputSize(std::size_t profile_size, bool iccp_needs_padding,
                          std::size_t image_size);

// Exact largest compressed payload size that fits within MAX_PROGRAM_FILE_SIZE
// in standard mode once the ICCP template, filename, secretstream framing, RIFF
// padding, and cover image are accounted for.
[[nodiscard]] std::size_t
maxStandardCompressedSize(std::size_t image_size, std::size_t filename_size);

// Exact final Bluesky WebP output size once compressed payload length is known,
// accounting for EXIF framing, optional Base64/XMP overflow, and RIFF padding.
[[nodiscard]] std::size_t exactBlueskyOutputSize(std::size_t image_size,
                                                 std::size_t compressed_size,
                                                 std::size_t filename_size);

void concealData(vBytes &image_vec, Option option,
                 const fs::path &data_file_path);
