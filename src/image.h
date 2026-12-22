#pragma once

#include "common.h"

#include <cstddef>
#include <span>

struct ImageInfo {
  int width;
  int height;
};

[[nodiscard]] ImageInfo validateImageHeader(std::span<const Byte> image_data);

[[nodiscard]] ImageInfo
validateAndPrepareImage(vBytes &image_vec,
                        std::size_t target_max_vp8_bytes = 0);
