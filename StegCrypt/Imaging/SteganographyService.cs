using System.Buffers.Binary;
using System.Security.Cryptography;
using StegCrypt.Security;

namespace StegCrypt.Imaging;

/// <summary>
/// Embeds and extracts encrypted data in RGB channel least-significant bits.
/// The implementation is independent of the concrete image library.
/// </summary>
public sealed class SteganographyService
{
  private static ReadOnlySpan<byte> Magic => "STEG"u8;
  private const byte FormatVersion = 2;

  private const int SaltOffset = 5;
  private const int IvOffset = SaltOffset + KeyDerivation.SaltSize;
  private const int LengthOffset = IvOffset + CryptoService.AesBlockSizeBytes;

  private readonly IImageAdapter _adapter;

  /// <summary>
  /// Header size: magic (4), version (1), salt (16), IV (16), length (8).
  /// </summary>
  public const int HeaderSize = LengthOffset + sizeof(ulong);

  /// <summary>Gets the name of the image backend used by this service.</summary>
  public string BackendName => _adapter.Name;

  /// <summary>
  /// Creates a steganography service.
  /// SkiaSharp is selected by default. Set <c>STEGCRYPT_IMAGE_BACKEND=imagesharp</c>
#if IMAGESHARP
    /// or inject <see cref="ImageSharpImageAdapter"/> to use ImageSharp.
#else
  /// to use ImageSharp when the application is built with the ImageSharp backend enabled.
#endif
  /// </summary>
  /// <param name="adapter">Optional image adapter.</param>
  public SteganographyService(IImageAdapter? adapter = null)
  {
    _adapter = adapter ?? ImageAdapterFactory.Create();
  }

  /// <summary>
  /// Embeds an encrypted message into an input image and writes a lossless PNG.
  /// </summary>
  /// <param name="coverImagePath">Path to the source image.</param>
  /// <param name="outputPngPath">Destination PNG path.</param>
  /// <param name="message">Encrypted message to embed.</param>
  public void Embed(
      string coverImagePath,
      string outputPngPath,
      EncryptedMessage message)
  {
    ArgumentException.ThrowIfNullOrWhiteSpace(coverImagePath);
    ArgumentException.ThrowIfNullOrWhiteSpace(outputPngPath);
    ArgumentNullException.ThrowIfNull(message);
    message.ThrowIfDisposed();

    if (!File.Exists(coverImagePath))
    {
      throw new FileNotFoundException("The cover image does not exist.", coverImagePath);
    }

    string inputPath = Path.GetFullPath(coverImagePath);
    string outputPath = Path.GetFullPath(outputPngPath);

    if (string.Equals(inputPath, outputPath, StringComparison.OrdinalIgnoreCase))
    {
      throw new ArgumentException(
          "The output PNG must not overwrite the original cover image.",
          nameof(outputPngPath));
    }

    if (!string.Equals(Path.GetExtension(outputPath), ".png", StringComparison.OrdinalIgnoreCase))
    {
      throw new ArgumentException("The output file must have a .png extension.", nameof(outputPngPath));
    }

    string? outputDirectory = Path.GetDirectoryName(outputPath);
    if (string.IsNullOrEmpty(outputDirectory) || !Directory.Exists(outputDirectory))
    {
      throw new DirectoryNotFoundException("The output directory does not exist.");
    }

    byte[] data = message.DataBytes;
    ValidatePayloadShape(data.Length);

    byte[] header = new byte[HeaderSize];
    byte[] serialized = new byte[checked(HeaderSize + data.Length)];
    string temporaryPath = Path.Combine(
        outputDirectory,
        $".{Path.GetFileNameWithoutExtension(outputPath)}.{Guid.NewGuid():N}.tmp.png");

    try
    {
      Magic.CopyTo(header.AsSpan(0, Magic.Length));
      header[4] = FormatVersion;
      message.SaltBytes.CopyTo(header, SaltOffset);
      message.IVBytes.CopyTo(header, IvOffset);

      BinaryPrimitives.WriteUInt64BigEndian(
          header.AsSpan(LengthOffset, sizeof(ulong)),
          checked((ulong)data.Length));

      header.CopyTo(serialized, 0);
      data.CopyTo(serialized, HeaderSize);

      RgbaImage image = _adapter.Load(inputPath);
      long capacityBits = image.RgbCapacityBits;
      long requiredBits = checked((long)serialized.Length * 8);

      if (requiredBits > capacityBits)
      {
        long availableBytes = capacityBits / 8;
        throw new InvalidOperationException(
            $"Insufficient image capacity. Payload requires {serialized.Length:N0} bytes, " +
            $"but the image can store at most {availableBytes:N0} complete bytes " +
            $"({image.Width} x {image.Height} pixels, 3 bits per pixel). Use a larger image.");
      }

      WriteBits(image, serialized);
      _adapter.SavePng(image, temporaryPath);

      // The temporary file is in the destination directory, keeping the rename atomic on a volume.
      File.Move(temporaryPath, outputPath, overwrite: true);
    }
    finally
    {
      CryptographicOperations.ZeroMemory(header);
      CryptographicOperations.ZeroMemory(serialized);

      if (File.Exists(temporaryPath))
      {
        File.Delete(temporaryPath);
      }
    }
  }

  /// <summary>Extracts an encrypted payload. The caller owns and must dispose the result.</summary>
  /// <param name="imagePath">Path to the image containing a StegCrypt payload.</param>
  public EncryptedMessage Extract(string imagePath)
  {
    ArgumentException.ThrowIfNullOrWhiteSpace(imagePath);

    if (!File.Exists(imagePath))
    {
      throw new FileNotFoundException("The stego image does not exist.", imagePath);
    }

    RgbaImage image = _adapter.Load(imagePath);
    long capacityBits = image.RgbCapacityBits;

    if (capacityBits < (long)HeaderSize * 8)
    {
      throw new InvalidDataException("The image is too small to contain a StegCrypt header.");
    }

    byte[] header = ReadBits(image, startBit: 0, byteCount: HeaderSize);
    byte[]? payload = null;

    try
    {
      if (!header.AsSpan(0, Magic.Length).SequenceEqual(Magic))
      {
        throw new InvalidDataException("No StegCrypt payload was found in this image.");
      }

      if (header[4] != FormatVersion)
      {
        throw new InvalidDataException(
            $"Unsupported StegCrypt format version: {header[4]}.");
      }

      ulong payloadLength = BinaryPrimitives.ReadUInt64BigEndian(
          header.AsSpan(LengthOffset, sizeof(ulong)));

      if (payloadLength > int.MaxValue)
      {
        throw new InvalidDataException("The embedded payload is too large to process.");
      }

      int payloadLengthInt = (int)payloadLength;
      ValidatePayloadShape(payloadLengthInt);

      long requiredBits = checked(((long)HeaderSize + payloadLengthInt) * 8);
      if (requiredBits > capacityBits)
      {
        throw new InvalidDataException(
            "The image does not contain the number of payload bits declared in its header. " +
            "The image may be truncated or corrupted.");
      }

      payload = ReadBits(
          image,
          startBit: (long)HeaderSize * 8,
          byteCount: payloadLengthInt);

      byte[] salt = header.AsSpan(SaltOffset, KeyDerivation.SaltSize).ToArray();
      byte[] iv = header.AsSpan(IvOffset, CryptoService.AesBlockSizeBytes).ToArray();

      EncryptedMessage result = new(salt, iv, payload);
      payload = null; // Ownership transferred to EncryptedMessage.
      return result;
    }
    finally
    {
      CryptographicOperations.ZeroMemory(header);
      if (payload is not null)
      {
        CryptographicOperations.ZeroMemory(payload);
      }
    }
  }

  /// <summary>Gets the raw RGB embedding capacity in bits for an image size.</summary>
  public static long GetCapacityBits(int width, int height)
  {
    ArgumentOutOfRangeException.ThrowIfNegativeOrZero(width);
    ArgumentOutOfRangeException.ThrowIfNegativeOrZero(height);
    return checked((long)width * height * 3L);
  }

  /// <summary>Gets the raw whole-byte RGB embedding capacity for an image size.</summary>
  public static long GetCapacityBytes(int width, int height) => GetCapacityBits(width, height) / 8;

  private static void ValidatePayloadShape(int payloadLength)
  {
    int ciphertextLength = payloadLength - CryptoService.AuthenticationTagSize;
    if (ciphertextLength < CryptoService.AesBlockSizeBytes ||
        ciphertextLength % CryptoService.AesBlockSizeBytes != 0)
    {
      throw new InvalidDataException("The embedded encrypted payload has an invalid length.");
    }
  }

  private static void WriteBits(RgbaImage image, byte[] source)
  {
    byte[] pixels = image.PixelData;
    long bitIndex = 0;
    long totalBits = checked((long)source.Length * 8);

    // Each pixel is [R, G, B, A]. Alpha is deliberately untouched.
    for (int pixelOffset = 0; bitIndex < totalBits; pixelOffset += 4)
    {
      WriteChannel(pixels, pixelOffset, source, ref bitIndex, totalBits);
      WriteChannel(pixels, pixelOffset + 1, source, ref bitIndex, totalBits);
      WriteChannel(pixels, pixelOffset + 2, source, ref bitIndex, totalBits);
    }

    if (bitIndex != totalBits)
    {
      throw new InvalidOperationException("The image did not have enough RGB channel capacity.");
    }
  }

  private static void WriteChannel(
      byte[] pixels,
      int channelOffset,
      byte[] source,
      ref long bitIndex,
      long totalBits)
  {
    if (bitIndex >= totalBits)
    {
      return;
    }

    int byteIndex = (int)(bitIndex >> 3);
    int bitPosition = 7 - (int)(bitIndex & 7);
    int bit = (source[byteIndex] >> bitPosition) & 1;

    pixels[channelOffset] = (byte)((pixels[channelOffset] & 0xFE) | bit);
    bitIndex++;
  }

  private static byte[] ReadBits(RgbaImage image, long startBit, int byteCount)
  {
    byte[] destination = new byte[byteCount];
    byte[] pixels = image.PixelData;
    long sourceBitIndex = 0;
    long destinationBitIndex = 0;
    long totalBits = checked((long)byteCount * 8);

    for (int pixelOffset = 0;
         pixelOffset < pixels.Length && destinationBitIndex < totalBits;
         pixelOffset += 4)
    {
      ReadChannel(pixels[pixelOffset], destination, startBit,
          ref sourceBitIndex, ref destinationBitIndex, totalBits);
      ReadChannel(pixels[pixelOffset + 1], destination, startBit,
          ref sourceBitIndex, ref destinationBitIndex, totalBits);
      ReadChannel(pixels[pixelOffset + 2], destination, startBit,
          ref sourceBitIndex, ref destinationBitIndex, totalBits);
    }

    if (destinationBitIndex != totalBits)
    {
      CryptographicOperations.ZeroMemory(destination);
      throw new InvalidDataException("The image ended before the requested payload could be extracted.");
    }

    return destination;
  }

  private static void ReadChannel(
      byte channel,
      byte[] destination,
      long startBit,
      ref long sourceBitIndex,
      ref long destinationBitIndex,
      long totalBits)
  {
    long currentSourceBit = sourceBitIndex++;
    if (currentSourceBit < startBit || destinationBitIndex >= totalBits)
    {
      return;
    }

    int byteIndex = (int)(destinationBitIndex >> 3);
    int bitPosition = 7 - (int)(destinationBitIndex & 7);
    destination[byteIndex] |= (byte)((channel & 1) << bitPosition);
    destinationBitIndex++;
  }
}
