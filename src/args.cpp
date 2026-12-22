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

wbpdv is a metadata "steganography-like" command-line tool used for concealing and extracting
any file type within and from a WEBP image.

──────────────────────────
Compile & run (Linux)
──────────────────────────

  $ sudo apt update
  $ sudo apt install g++ cmake ninja-build util-linux libsodium-dev zlib1g-dev libdeflate-dev libwebp-dev

  $ chmod +x compile_wbpdv.sh
  $ ./compile_wbpdv.sh

  $ sudo cp wbpdv /usr/bin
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

Share your "file-embedded" WEBP image on the following compatible sites.

Size limit is measured by the combined size of cover image + data file:

	• Mastodon  (16 MB)
	• Tumblr    (9 MB)
	• Bluesky   (2,000,000 Bytes / ~1.9MB)

Bluesky - Total output image file must not exceed 2,000,000 bytes (use -b option).

	• Cover image + compressed/encrypted data file must fit within 2,000,000 Bytes.
	• Use a smaller cover image to maximize data file capacity for Bluesky.
	• Note: The compressed & encrypted data file (if it exceeds 64KB) is base64-encoded,
	  which increases its size by ~33%. Account for this overhead when estimating capacity.

──────────────────────────
Modes
──────────────────────────

  conceal - Compresses, encrypts and embeds your secret data file within a WEBP cover image.
            Note: Lossless or alpha-containing cover images are re-encoded to lossy RGB WEBP
            (quality 75), which discards transparency and can slightly alter image appearance.

  recover - Decrypts, uncompresses and extracts the concealed data file from a WEBP cover image
            (recovery KEY/PIN required).

            Conceal prints a 128-bit recovery KEY: 24 letters and digits in groups
            of four (XXXX-XXXX-XXXX-XXXX-XXXX-XXXX). Its last two characters are a
            check, so most typing mistakes are reported before any decryption.
            Recover asks for "KEY:" or "PIN:" to match what the image takes.

            Note: images made before wbpdv 4.0 use a numeric recovery PIN, which
            still works. It is canonicalized — leading zeros are ignored, so
            "00123" and "123" are the same PIN.

            The recovered file is created readable only by you (mode 0600).
            The output image from conceal mode follows your umask, as it is
            meant to be shared.

──────────────────────────
Platform options for conceal mode
──────────────────────────

-b (Bluesky) : Creates compatible "file-embedded" WEBP images for posting on Bluesky.

$ wbpdv conceal -b my_image.webp hidden.doc

These images are only compatible for posting on Bluesky.

You must use the Python script "bsky/create_bsky_post.py" to post images to Bluesky.
Posting via the Bluesky website or mobile app will NOT work.

You also need to create an app password for your Bluesky account to use with the script:-
https://bsky.app/settings/app-passwords

Install its Python dependencies, then provide credentials through environment
variables so the app password is not exposed in the command line shown by `ps`:

$ python3 -m pip install requests beautifulsoup4 pillow
$ export ATP_AUTH_HANDLE=you.bsky.social
$ read -rsp "Bluesky app password: " ATP_AUTH_PASSWORD; export ATP_AUTH_PASSWORD; echo

Here is a basic usage example for the create_bsky_post.py Python script:

Standard image post to your profile/account.

$ python3 bsky/create_bsky_post.py --image your_image.webp \
    --alt-text "alt-text here [optional]" "standard post text here [required]"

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
  if (argc == 4) {
    return {Mode::conceal, Option::None, requireArg(argc, argv, 2, usage),
            requireArg(argc, argv, 3, usage)};
  }
  if (argc == 5 &&
      std::string_view(requireArg(argc, argv, 2, usage)) == "-b") {
    return {Mode::conceal, Option::Bluesky, requireArg(argc, argv, 3, usage),
            requireArg(argc, argv, 4, usage)};
  }
  ProgramArgs::die(usage);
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
