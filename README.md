# StegCrypt

Cross-platform console application for hiding encrypted UTF-8 messages in images using RGB least-significant-bit (LSB) steganography. It provides a command-line interface and an interactive Terminal.Gui 2 interface.

The image-processing layer is adapter-based. **SkiaSharp is the default backend**; ImageSharp remains available as an alternative. Both adapters exchange the same tightly packed, unpremultiplied RGBA8 buffer with the LSB implementation, so payload layout and encoded files are backend-independent.

## Requirements

- .NET 11 SDK (11.0.100 or a newer .NET 11 servicing SDK)
- Internet access on first restore to download NuGet dependencies

The application performs no network activity at runtime and works completely offline. The only dependencies are image processing and terminal UI libraries; there is no telemetry, update check, or any other internet access. Once built (or after the framework-dependent release archive is extracted), it runs on an air-gapped machine with only the .NET 11 runtime installed.

Dependencies:

- `SkiaSharp` 4.159.0-rc.2.26576.7 (pre-release)
- `SkiaSharp.NativeAssets.Linux.NoDependencies` 4.159.0-rc.2.26576.7 (pre-release, Linux native runtime)
- `SixLabors.ImageSharp` 4.1.4 (optional backend)
- `Terminal.Gui` 2.6.1-develop.24 (pre-release)
- `System.CommandLine` 3.0.0-rc.3 (pre-release, CLI parsing)

SkiaSharp and Terminal.Gui are pinned to their newest pre-release builds; ImageSharp uses the latest stable release.

SkiaSharp's NuGet package supplies the native runtime dependencies for Windows and macOS; this project adds the Linux no-dependencies runtime package explicitly. That Linux variant avoids a Fontconfig dependency, which is not needed by this bitmap-only application. The package reference is intentionally unconditional: it only contains `runtimes/linux-*` assets, so NuGet selects nothing from it on Windows and macOS, and a `RuntimeIdentifier` condition could silently drop it in framework-dependent builds. See the [SkiaSharp package deployment guidance](https://github.com/mono/SkiaSharp/blob/main/documentation/dev/packages.md).

## Build

```sh
dotnet restore
dotnet build StegCrypt.slnx -c Release
dotnet test StegCrypt.slnx -c Release
```

The `StegCrypt.Tests` project contains an xUnit suite covering the crypto service, key derivation, steganography embed/extract (including corrupted-header rejection), image adapters, and the round-trip verifier.

## Run

Launch the Terminal.Gui interface:

```sh
dotnet run --project StegCrypt
# or
dotnet run --project StegCrypt -- ui
```

Encode a message directly:

```sh
dotnet run --project StegCrypt -- encode photograph.png hidden.png --message "Hello from StegCrypt"
```

Encode a UTF-8 text file:

```sh
dotnet run --project StegCrypt -- encode photograph.png hidden.png --message-file message.txt
```

Decode to the console:

```sh
dotnet run --project StegCrypt -- decode hidden.png
```

Decode to a file:

```sh
dotnet run --project StegCrypt -- decode hidden.png --output recovered.txt
```

The CLI is built on `System.CommandLine`. Options accept both `--option value` and `--option=value` forms, `--message`/`-m` and `--output`/`-o` have short aliases, and every command supports `--help` (also available as the `help` subcommand or `-h`/`-?`).

The CLI prompts for the password without displaying its characters. Passwords are intentionally not accepted as command-line arguments, where they could be exposed through shell history or process listings.

For non-interactive use, pipe the password as a single line on stdin when input is redirected. In that mode the app reads the password from stdin instead of prompting, so always supply `--message` or `--message-file` (the interactive `Message:` prompt would consume the same stdin line):

```sh
printf '%s\n' 'your-password' | dotnet run --project StegCrypt -- encode photograph.png hidden.png --message-file message.txt
printf '%s\n' 'your-password' | dotnet run --project StegCrypt -- decode hidden.png --output recovered.txt
```

### Round-trip verification

Every encode operation (CLI and UI) verifies correctness before reporting success: the output PNG is immediately re-read, the payload is extracted and decrypted with the same password, and the result is compared character-for-character with the input secret message. If the round-trip does not yield the input message, encoding fails with an error instead of reporting success. This adds one extra key derivation and image read per encode.

## Image backends

### Select the backend

SkiaSharp is selected by default for both CLI commands and the Terminal.Gui interface.

The ImageSharp backend is compiled out by default. To enable it, build with `-p:EnableImageSharp=true` (for example `dotnet build -c Release -p:EnableImageSharp=true` or `dotnet run --project StegCrypt -p:EnableImageSharp=true -- ...`); the `--backend imagesharp` examples below only work in such a build. Six Labors licensing applies to Release builds with this backend; Debug builds do not require a license key and emit only informational warnings.

Select a backend per CLI operation:

```sh
# Explicit SkiaSharp (the default)
dotnet run --project StegCrypt -- encode photograph.png hidden.png --message "Secret" --backend skia
dotnet run --project StegCrypt -- decode hidden.png --backend skia

# Use ImageSharp instead
dotnet run --project StegCrypt -- encode photograph.png hidden.png --message "Secret" --backend imagesharp
dotnet run --project StegCrypt -- decode hidden.png --backend imagesharp
```

Set the environment variable to choose the default backend for the TUI and for CLI operations that omit `--backend`:

```sh
# Linux/macOS
export STEGCRYPT_IMAGE_BACKEND=imagesharp
dotnet run --project StegCrypt

# PowerShell
$env:STEGCRYPT_IMAGE_BACKEND = "imagesharp"
dotnet run --project StegCrypt
```

Supported names are `skia`, `skiasharp`, `image`, and `imagesharp` (case-insensitive). An explicit `--backend` value takes precedence over the environment variable.

### Adapter API

`IImageAdapter` exposes `Load` and `SavePng` and works with `RgbaImage`, a canonical RGBA8 raster representation. The two implementations are:

- `SkiaSharpImageAdapter` - default. Decodes into `SKColorType.Rgba8888` / `SKAlphaType.Unpremul` and copies each row using the bitmap's actual row stride.
- `ImageSharpImageAdapter` - optional. Decodes into `Rgba32` and maps each pixel to the same RGBA8 representation.

You can inject an adapter directly when using the services from another .NET application:

```csharp
using StegCrypt.Imaging;

SteganographyService skia = new(); // SkiaSharp by default
SteganographyService imageSharp = new(new ImageSharpImageAdapter());
```

The LSB implementation does not depend on either image library. Both adapters preserve alpha and modify only the least significant bits of the R, G, and B channels.

## Cryptographic format

- Input text is encoded as UTF-8 and compressed with `DeflateStream`.
- PBKDF2-HMAC-SHA256 derives 64 bytes using exactly **600,000 iterations** and a random 16-byte salt.
- The first 32 derived bytes are the AES-256 key; the next 32 bytes are a separate HMAC-SHA256 key.
- AES uses CBC mode, a random 16-byte IV, and PKCS7 padding.
- HMAC-SHA256 authenticates a domain-separation string, salt, IV, and ciphertext. The tag is checked in constant time before CBC decryption.
- A 64 MiB maximum decompressed output is enforced by default to limit decompression-bomb impact. This can be customized through `CryptoService`.

### Embedded header (format version 2)

| Field                                       |     Size |
| ------------------------------------------- | -------: |
| Magic (`STEG`)                              |  4 bytes |
| Version                                     |   1 byte |
| PBKDF2 salt                                 | 16 bytes |
| AES IV                                      | 16 bytes |
| Payload length (big-endian unsigned 64-bit) |  8 bytes |
| Ciphertext + HMAC-SHA256 tag                | Variable |

The payload length counts the ciphertext **and** the 32-byte authentication tag. Payload bits are read/written most-significant-bit first, one bit per channel, in R > G > B order. The alpha channel is not modified.

## Capacity

The raw embedding capacity is:

```text
floor(width * height * 3 / 8) bytes
```

The actual message capacity is lower because the binary header, AES padding, and authentication tag must also fit. The application checks capacity before writing the output and reports the required and available byte counts.

## Security and operational notes

- Steganography hides the presence of data imperfectly; statistical analysis can reveal LSB embedding. Encryption protects message confidentiality, not the existence of a payload.
- Use a long, unique, randomly generated password. The salt and IV are stored in the image and are not secret.
- Each encryption generates a fresh salt and IV using `RandomNumberGenerator`.
- The fixed 600,000 PBKDF2 iteration count is used by format version 2. Version 1 from an earlier draft used 20,000 iterations and is intentionally rejected rather than ambiguously interpreting its KDF settings.
- PNG is required for the output. JPEG is lossy; recompression can destroy LSB data. Resizing, cropping, color correction, palette conversion, and many social-media upload pipelines can also corrupt the payload.
- AES-CBC is paired with encrypt-then-MAC authentication. Do not remove HMAC verification or decrypt unauthenticated CBC ciphertext.
- SkiaSharp is MIT-licensed. Review the [Six Labors ImageSharp license](https://sixlabors.com/pricing/) before distributing the optional ImageSharp backend commercially.
- This is an educational utility, not a substitute for a security review before handling high-value secrets.

## License

MIT License
