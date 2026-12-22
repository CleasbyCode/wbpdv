#pragma once

#include "common.h"

#include <limits>
#include <span>
#include <string_view>

// Exact Base64 encoded length for `input_size` raw bytes; throws
// std::overflow_error on arithmetic overflow.
[[nodiscard]] std::size_t
base64EncodedSize(std::size_t input_size,
                  std::string_view overflow_error = "Base64 encode size overflow.");

// Both helpers append to their destination vector, which may reallocate, so
// the input must not be a span into that same vector.
void binaryToBase64(std::span<const Byte> binary_data, vBytes &output_vec);
void appendBase64AsBinary(std::span<const Byte> base64_data,
                          vBytes &destination_vec,
                          std::size_t max_decoded_append_size =
                              std::numeric_limits<std::size_t>::max());
