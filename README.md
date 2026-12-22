# wbpdv

**wbpdv** is a Linux command-line tool that encrypts a file and embeds it in the metadata of a WebP image. You can still view the image in a WebP viewer. Anyone inspecting its metadata can detect the embedded data.

**Save the recovery KEY.** wbpdv prints it once during concealment and keeps no separate copy. Anyone with the image and KEY can recover the file. Send the KEY through a separate confidential channel.

You can also use the [web edition](https://cleasbycode.co.uk/wbpdv/app/). The commands and local security guarantees below describe the native C++ CLI.

## Try the demo

[Download the original demo WebP](https://raw.githubusercontent.com/CleasbyCode/wbpdv/main/demo_image/wbpdv_188189.webp) and save it as `wbpdv_188189.webp`. After installation, run `wbpdv recover wbpdv_188189.webp` in the download directory. At the `KEY:` prompt, enter `YT2m-hZFa-TFqa-3kC9-6amo-qyvh`. The demo recovers `bitter_lesson.txt` (6,877 bytes).

![Demo WebP containing bitter_lesson.txt](https://raw.githubusercontent.com/CleasbyCode/wbpdv/main/demo_image/wbpdv_188189.webp)

## Build and install

Use 64-bit Linux with CMake 3.20 or newer, [libdeflate 1.19 or newer](https://github.com/ebiggers/libdeflate/blob/master/NEWS.md) and a C++23 toolchain. Choose GCC 14 or newer, or Clang 18 or newer with libstdc++ 14 or newer. The release build uses `-march=native`, so build on the machine where you plan to run wbpdv.

On Debian or Ubuntu, start in the repository root. Check the installed versions below, as some distributions provide older packages.

```console
$ sudo apt update
$ sudo apt install g++ cmake ninja-build pkg-config util-linux libsodium-dev zlib1g-dev libdeflate-dev libwebp-dev
$ g++ --version
$ cmake --version
$ pkg-config --modversion libdeflate
$ cd src
$ chmod +x compile_wbpdv.sh
$ ./compile_wbpdv.sh
```

The executable is now available as `./wbpdv`. To use the commands below from any directory, install it in a directory on your `PATH`.

```console
$ sudo install -m 755 wbpdv /usr/local/bin/wbpdv
```

## Usage

```text
Usage: wbpdv conceal [-b] <cover_image> <secret_file>
       wbpdv recover <cover_image>
       wbpdv --info
```

### Conceal and recover a file

Start with a cover named `cover.webp` in a fresh directory. The first command creates a small text file. Your recovery KEY, output filename, file size and list of suggested platforms will vary.

```console
$ printf 'Hello, WebP!\n' > message.txt
$ wbpdv conceal cover.webp message.txt

Platform compatibility for output image:-

 ✓ Mastodon
 ✓ Tumblr

Recovery KEY: [***Y3FW-X15H-qLsk-3xr7-vi2R-iJss***]

Important: Keep your KEY safe, so that you can extract the hidden file.

Saved "file-embedded" WEBP image: wbpdv_374485.webp (2184 bytes).

Complete!
```

Use the filename printed by your run. Enter only the KEY between the asterisks, preserving letter case. In this example, `message.txt` is still present, so wbpdv saves the recovered copy as `message_1.txt`.

```console
$ wbpdv recover wbpdv_374485.webp

KEY: ****-****-****-****-****-****

Extracted hidden file: message_1.txt (13 bytes).

Complete! Please check your file.
$ cmp message.txt message_1.txt
```

A successful `cmp` prints nothing. Both commands save files in the current directory and leave existing files untouched. Recovery tries numbered suffixes before the extension, preserving compound extensions such as `archive_1.tar.gz`. Recovered files use owner-only permissions (mode `0600`). Concealed images use mode `0666`. Your umask can further restrict these permissions.

### KEY and PIN entry

wbpdv 4.0 creates KDF4 images and prompts for a `KEY` during recovery. Each KEY represents 128 random bits as 22 Base58 characters followed by two checksum characters. The checksum catches most typing errors before decryption. Older KDF2 and KDF3 images prompt for their original numeric `PIN`. Other legacy formats may require an earlier wbpdv release.

At a terminal, secret characters appear as asterisks and grouping hyphens remain visible. Spaces and tabs are ignored. If wbpdv cannot disable terminal echo, it refuses to read the secret. Recovery also accepts a KEY or PIN through standard input.

### Input and output limits

| Item | Requirement |
| --- | --- |
| Cover image | A non-animated `.webp` file, 30 bytes to 20 MiB, with at most 40,000,000 pixels |
| Secret file | A non-empty regular file of any type, up to 1 GiB |
| Secret filename | Valid UTF-8, at most 20 Unicode code points including the extension |
| Standard output image | At most 1 GiB |
| Bluesky output image (`-b`) | At most 2,000,000 bytes (about 1.9 MiB) |

The secret filename cannot start with a dot or hyphen, end with a dot or space, or contain path separators, reserved characters such as `:`, `*` and `?`, control characters or disallowed Unicode formatting characters. See the [filename checks](io_utils.cpp) for the complete rules.

**The entire output image must fit.** A 1 GiB input can fit in standard mode only if compression saves enough space for the prepared cover, filename, encryption framing, metadata and padding.

wbpdv discards the cover's existing metadata. It reuses a suitable opaque lossy VP8 image when possible. Lossless images and images with transparency are re-encoded as lossy WebP at quality 75. Losing transparency can substantially change the appearance. Keep the original cover.

## How concealment works

wbpdv packages the file in a zlib stream using libdeflate or zlib. It can use stored blocks for data that compresses poorly. It encrypts the filename and stream with libsodium's XChaCha20-Poly1305 secretstream and places the encrypted data in [WebP metadata chunks](https://developers.google.com/speed/webp/docs/riff_container).

| Mode | Storage | Intended sharing workflow |
| --- | --- | --- |
| Default | ICC profile in the `ICCP` chunk | Mastodon or Tumblr |
| `-b` | EXIF Artist field, with optional XMP overflow | Bluesky |

Bluesky mode stores up to 65,000 bytes of the encrypted payload in EXIF. Only the overflow is Base64-encoded in XMP. Base64 adds roughly one third to the size of that portion.

## Sharing and downloading images

Use the **final WebP size** printed by wbpdv. The Mastodon and Tumblr figures are wbpdv's recommendations. A site can accept an upload and still remove the metadata during processing.

| Platform | wbpdv guidance |
| --- | --- |
| Mastodon | Up to 16 MiB. Check your server's [image size limit](https://docs.joinmastodon.org/entities/Instance/). |
| Tumblr | Up to 9 MiB. This conservative threshold is below [Tumblr's general image upload limit](https://help.tumblr.com/knowledge-base/image-gif-troubleshooting/). |
| Bluesky | Use `-b`. Both wbpdv and the bundled helper enforce 2,000,000 bytes. |

Download the **original uploaded file**. Thumbnails, resized previews, screenshots and re-encoded images can lose the embedded data. Test recovery from the downloaded copy before relying on a post. Keep your original files and KEY.

### Post to Bluesky

From the repository's `src` directory, create the image with `wbpdv conceal -b cover.webp message.txt`. Use the [posting helper](bsky/create_bsky_post.py) to upload the original bytes. The website and mobile app may process the image and remove its metadata.

Use Python 3.11 or newer with virtual environment support. Install the pinned dependencies and create a [Bluesky app password](https://bsky.app/settings/app-passwords). Replace the example handle and enter that password at the Bash prompt. Keep your main account password and the wbpdv KEY out of the post.

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r bsky/requirements.txt
export ATP_AUTH_HANDLE='your-handle.bsky.social'
read -rsp 'Bluesky app password: ' ATP_AUTH_PASSWORD
echo
export ATP_AUTH_PASSWORD
```

**The next command publishes immediately.** Replace the caption, filename and image description. The `--original-link-in-post` option includes a download link for one original image. To place links in the image descriptions instead, use `--original-link-in-alt`.

```bash
python3 bsky/create_bsky_post.py "My post" --image your_image.webp \
    --alt-text "Describe the image" --original-link-in-post
unset ATP_AUTH_PASSWORD
```

See the [helper guide](bsky/README.md) for authentication, multiple images, download links and verification.

### Video demonstrations

These recordings show an earlier release with numeric PINs. Current concealment generates a KEY. Platform interfaces may have changed.

**1. Conceal and recover a text file with the CLI**

https://github.com/user-attachments/assets/7c725045-b3f0-4bd1-890f-7810a721ca5c

**2. Use the web edition to embed and recover an image**

https://github.com/user-attachments/assets/5520d223-e179-4ab1-81ee-bfd8a42197f2

**3. Share an embedded image on Bluesky using `-b`**

https://github.com/user-attachments/assets/27a12ef6-de2d-4c7b-9bff-e85f2de18495

**4. Recover an audio file from a Mastodon download**

https://github.com/user-attachments/assets/ef39f5fc-caed-4bc7-a80d-ff478095415e

**5. Download a WebP from Tumblr and recover the hidden file**

https://github.com/user-attachments/assets/39e89290-ac20-40b6-8a27-289f8680a3d2

## Recovery KEY format

For interoperability with wbpdv 4.0, generate 16 cryptographically random bytes and reject the all-zero value.

1. **Body.** Interpret the bytes as an unsigned 128-bit big-endian integer. Encode it most significant digit first in the Bitcoin Base58 alphabet, padding on the left with `1` (zero) to exactly 22 digits.
2. **Checksum.** Append two characters computed from the raw bytes. The domain label is 18 ASCII bytes with no terminating NUL. Use unkeyed BLAKE2b with a 32-byte digest, zero-based indexing and integer division.

   ```text
   alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
   digest   = BLAKE2b-256(ASCII("wbpdv key check v1") || key_bytes)
   value    = big_endian_u32(digest[0:4]) mod 3364
   check    = alphabet[value div 58] || alphabet[value mod 58]
   ```

3. **Display.** Separate the 24 characters into six groups of four joined by hyphens.

During parsing, ignore spaces, tabs and grouping hyphens. Preserve case. A 24-character entry is a KEY candidate even if every character is a digit. For legacy PINs, discard leading zeros and accept 1–20 significant decimal digits in the range 1 to 18446744073709551615.

| Key bytes (hex) | KEY |
| --- | --- |
| `00000000000000000000000000000001` | `1111-1111-1111-1111-1111-12NH` |
| `00000000000000000000000000000f2c` | `1111-1111-1111-1111-1112-9y11` (*check value 0*) |
| `0000000000000000000000000000057a` | `1111-1111-1111-1111-1111-RBzz` (*check value 3363*) |
| `000102030405060708090a0b0c0d0e0f` | `112d-rXXU-ifSr-RnXL-GbXg-8Egn` |
| `80000000000000000000000000000000` | `GokL-Usho-3eiV-vNYN-d1wg-fyVk` |
| `ffffffffffffffffffffffffffffffff` | `YcVf-xkQb-6JRz-qk5k-F2tN-LvN3` |

**Key derivation.** KDF4 uses libsodium's `crypto_pwhash` with `crypto_pwhash_ALG_ARGON2ID13`, a 32-byte output, an operation limit of 2 and a memory limit of 64 MiB. The password is the 16 raw KEY bytes. The image stores the random salt and the two limits, with memory expressed in KiB. KDF4 shares KDF3's metadata layout. KDF2 and KDF3 use the PIN's canonical decimal digits as the password. KDF2 uses the fixed historical limits.

## Security model and limitations

| Property | What wbpdv protects |
| --- | --- |
| File contents and original filename | Both are encrypted and authenticated. Recovery also checks the filename before writing. |
| Stream integrity | [libsodium secretstream](https://doc.libsodium.org/secret-key_cryptography/secretstream) authenticates frames of up to 1 MiB of plaintext. Recovery verifies the final frame before creating the output file. |
| Cover image and dimensions | Public. Payload authentication does not authenticate the outer image or its dimensions. |
| Size and metadata | Observable. Inspecting the chunks can reveal the presence of a concealed file. |
| Sender identity | Possession of a shared KEY does not establish who created the image. |
| Recovered content | wbpdv does not check whether a file is safe to open. Treat it according to its source and type. |

**KEY delivery.** Concealment writes and flushes the KEY to standard output before publishing the image. If KEY delivery fails, wbpdv exits without publishing the image. A later failure printing the completion message can occur after publication. Protect terminal scrollback, redirected output and logs that may contain the KEY.

**Process memory.** At startup wbpdv tries to disable ordinary core dumps (`RLIMIT_CORE = 0`) and mark the process non-dumpable (`PR_SET_DUMPABLE = 0`). It warns on standard error if either operation fails. Where `RLIMIT_MEMLOCK` permits, wbpdv uses reference-counted page locks via `sodium_mlock()` for the recovery secret, derived key and secretstream state.

wbpdv wipes sensitive buffers with `sodium_memzero()` and uses wiping allocators for zlib and libdeflate. Copies can remain in OS caches, swap, pipes and library internals. For sensitive deployments, use encrypted swap or disable it and restrict crash reporting.

**Temporary files.** Where supported, wbpdv uses `O_TMPFILE` for concealed images and recovered files. An unpublished, unnamed file disappears when the last descriptor closes. On filesystems without this support, wbpdv can stage output in a private directory (mode `0700`). A crash or forced termination can leave staged files, including recovered plaintext, in that directory.

Keep system libraries and helper dependencies up to date.

## Third-party software and assets

### Native application

The standard Linux build links to these system libraries dynamically.

| Library | Purpose | License and attribution |
| --- | --- | --- |
| [libsodium](https://github.com/jedisct1/libsodium) | Random generation, Argon2id and secretstream | [ISC](https://github.com/jedisct1/libsodium/blob/master/LICENSE) · © 2013–2026 Frank Denis |
| [zlib](https://github.com/madler/zlib) | Streaming compression and decompression | [zlib](https://github.com/madler/zlib/blob/develop/LICENSE) · © 1995–2026 Jean-loup Gailly and Mark Adler |
| [libdeflate](https://github.com/ebiggers/libdeflate) | Whole-buffer compression | [MIT](https://github.com/ebiggers/libdeflate/blob/master/COPYING) · © 2016 Eric Biggers and © 2024 Google LLC |
| [libwebp](https://github.com/webmproject/libwebp) | Image validation, decoding and encoding | [BSD 3-Clause](https://github.com/webmproject/libwebp/blob/main/COPYING) and [patent grant](https://github.com/webmproject/libwebp/blob/main/PATENTS) · © 2010 Google Inc. All rights reserved. |

The standard WebP template embeds a modified [sRGB-v2-micro.icc](https://github.com/saucecontrol/Compact-ICC-Profiles/blob/master/profiles/sRGB-v2-micro.icc) from [Compact ICC Profiles](https://github.com/saucecontrol/Compact-ICC-Profiles), released under [CC0 1.0](https://github.com/saucecontrol/Compact-ICC-Profiles/blob/master/license).

### Optional Bluesky helper

The [posting helper fork](https://gist.github.com/CleasbyCode/1eb678ca1fa1975b1c1e20aeec33637e) is based on Bryan Newbold's [AT Protocol Cookbook script](https://github.com/bluesky-social/cookbook/blob/main/python-bsky-post/create_bsky_post.py), released under [CC0 1.0](https://github.com/bluesky-social/cookbook/blob/main/LICENSE-CC0).

The helper uses Python's standard-library `HTMLParser` for HTML metadata. The [requirements file](bsky/requirements.txt) pins the following packages. Links include the projects' license information.

| Package | Purpose |
| --- | --- |
| [Requests](https://github.com/psf/requests/blob/main/LICENSE) | HTTP and Bluesky API requests. Apache 2.0. [NOTICE](https://github.com/psf/requests/blob/main/NOTICE) © 2019 Kenneth Reitz. |
| [Pillow](https://github.com/python-pillow/Pillow/blob/main/LICENSE) | Image validation and dimensions. MIT-CMU. PIL © 1997–2011 Secret Labs AB and © 1995–2011 Fredrik Lundh and contributors. Pillow © 2010 Jeffrey “Alex” Clark and contributors. |
| [regex](https://pypi.org/project/regex/) | Unicode grapheme counting for post length limits |
| [chardet](https://pypi.org/project/chardet/) | Character encoding detection for link previews |
| [urllib3](https://pypi.org/project/urllib3/) | HTTP connections and response handling |
| [idna](https://pypi.org/project/idna/) | Internationalized hostname handling |
