#include "args.h"

#include <format>
#include <print>
#include <stdexcept>
#include <string_view>

namespace {

void displayInfo() {
  std::print(R"(

WEBP Data Vehicle (wbpdv v4.0)
Created by Nicholas Cleasby (@CleasbyCode) 13/11/2024.

wbpdv conceals a file in WebP metadata and recovers it with a KEY or legacy PIN.

──────────────────────────
Compile & run (Linux)
──────────────────────────

  Requires 64-bit Linux, CMake 3.20+, libdeflate 1.19+ and GCC 14+
  or Clang 18+ with libstdc++ 14+. Build on the target CPU (-march=native).
  From the repository root on Debian or Ubuntu:

  $ sudo apt update
  $ sudo apt install g++ cmake ninja-build pkg-config util-linux libsodium-dev zlib1g-dev libdeflate-dev libwebp-dev

  $ cd src
  $ chmod +x compile_wbpdv.sh
  $ ./compile_wbpdv.sh

  $ sudo install -m 755 wbpdv /usr/local/bin/wbpdv
  $ wbpdv

──────────────────────────
Usage
──────────────────────────

  wbpdv conceal [-b] <cover_image> <secret_file>
  wbpdv recover <cover_image>
  wbpdv --info

──────────────────────────
Platform compatibility & size limits
──────────────────────────

Use the size of the complete output WebP, including metadata and padding.

  Mastodon  16 MiB recommended maximum (varies by server)
  Tumblr     9 MiB recommended maximum
  Bluesky   2,000,000 bytes (about 1.9 MiB), enforced with -b

Sites may resize images or strip metadata. Download the original file and
verify recovery before relying on a shared copy.

──────────────────────────
Modes
──────────────────────────

  conceal   Embed a non-empty file of up to 1 GiB. The standard output must
            fit within 1 GiB. Use a valid UTF-8 filename of up to 20 Unicode
            code points including the extension. Avoid leading dots or hyphens.

            Use a static .webp cover of 30 bytes to 20 MiB and at most
            40 million pixels. Existing metadata is discarded. Lossless and
            transparent covers are re-encoded at quality 75. Losing transparency
            can substantially change the image.

            Save the recovery KEY printed to stdout. Keep it private and
            share it separately from the image.

  recover   Enter the case-sensitive KEY when prompted. KDF2 and KDF3
            images use a numeric PIN with leading zeros ignored. Older
            formats may require an earlier release.
            Recovered files are owner-only in the current directory.
            If the name is taken, wbpdv adds a suffix such as _1.

──────────────────────────
Bluesky posting
──────────────────────────

$ wbpdv conceal -b my_image.webp hidden.doc

The first 65,000 encrypted bytes go into EXIF. Only overflow goes into
XMP, where Base64 adds about one third to the overflow size.

Use the posting helper to upload the original bytes. Run these Bash commands
from the directory containing bsky/ with Python 3.11 or newer. Create an app
password at https://bsky.app/settings/app-passwords.

$ python3 -m venv .venv
$ source .venv/bin/activate
$ python3 -m pip install -r bsky/requirements.txt
$ export ATP_AUTH_HANDLE=you.bsky.social
$ read -rsp "Bluesky app password: " ATP_AUTH_PASSWORD
$ echo
$ export ATP_AUTH_PASSWORD

Replace your_image.webp with the output filename. This publishes immediately.
For one image, --original-link-in-post adds a download link to the post.
Use --original-link-in-alt instead for a link in each image description.

$ python3 bsky/create_bsky_post.py "My post" --image your_image.webp \
    --alt-text "Describe the image" --original-link-in-post
$ unset ATP_AUTH_PASSWORD

)");
}

[[nodiscard]] std::string programName(int argc, char **argv) {
  if (argc >= 1 && argv != nullptr && argv[0] != nullptr) {
    return fs::path(argv[0]).filename().string();
  }
  return "wbpdv";
}

[[nodiscard]] std::string buildUsage(std::string_view prog) {
  return std::format("Usage: {} conceal [-b] <cover_image> <secret_file>\n"
                     "       {} recover <cover_image>\n"
                     "       {} --info",
                     prog, prog, prog);
}

[[nodiscard]] const char *requireArg(int argc, char **argv, int index,
                                     const std::string &usage) {
  if (argv == nullptr || index < 0 || index >= argc || argv[index] == nullptr) {
    ProgramArgs::die(usage);
  }
  return argv[index];
}

[[nodiscard]] ProgramArgs parseConcealArgs(int argc, char **argv,
                                           const std::string &usage) {
  const bool bluesky = std::string_view(requireArg(argc, argv, 2, usage)) == "-b";
  const int cover = bluesky ? 3 : 2;
  if (argc != cover + 2) {
    ProgramArgs::die(usage);
  }
  return {Mode::conceal, bluesky ? Option::Bluesky : Option::None,
          requireArg(argc, argv, cover, usage),
          requireArg(argc, argv, cover + 1, usage)};
}

[[nodiscard]] ProgramArgs parseRecoverArgs(int argc, char **argv,
                                           const std::string &usage) {
  if (argc != 3) {
    ProgramArgs::die(usage);
  }
  return {Mode::recover, Option::None, requireArg(argc, argv, 2, usage), {}};
}

} // namespace

void ProgramArgs::die(const std::string &usage) {
  throw std::runtime_error(usage);
}

std::optional<ProgramArgs> ProgramArgs::parse(int argc, char **argv) {
  const std::string usage = buildUsage(programName(argc, argv));

  if (argc < 2 || argv == nullptr) {
    die(usage);
  }

  const std::string_view command = requireArg(argc, argv, 1, usage);
  if (command == "--info") {
    if (argc != 2) {
      die(usage);
    }
    displayInfo();
    return std::nullopt;
  }

  if (command == "conceal") {
    return parseConcealArgs(argc, argv, usage);
  }

  if (command == "recover") {
    return parseRecoverArgs(argc, argv, usage);
  }

  die(usage);
}
