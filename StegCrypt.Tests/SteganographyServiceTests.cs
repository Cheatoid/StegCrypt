using System.Buffers.Binary;
using System.Security.Cryptography;
using StegCrypt.Imaging;
using StegCrypt.Security;

namespace StegCrypt.Tests;

public class SteganographyServiceTests : IDisposable
{
  private const string Password = "unit-test-password";

  private readonly string _directory;
  private readonly FakeImageAdapter _fake = new();
  private readonly SteganographyService _service;
  private readonly CryptoService _crypto = new();

  public SteganographyServiceTests()
  {
    _directory = Path.Combine(
      Path.GetTempPath(), "stegcrypt-tests-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(_directory);
    _service = new SteganographyService(_fake);
  }

  public void Dispose()
  {
    if (Directory.Exists(_directory))
    {
      Directory.Delete(_directory, recursive: true);
    }
  }

  private string PathIn(string fileName) => Path.Combine(_directory, fileName);

  private static byte[] SolidPixels(int width, int height, byte value = 0x80)
  {
    byte[] pixels = new byte[width * height * 4];
    for (int i = 0; i < pixels.Length; i += 4)
    {
      pixels[i] = value;
      pixels[i + 1] = (byte)(value ^ 0x40);
      pixels[i + 2] = (byte)(value ^ 0x20);
      pixels[i + 3] = 0xFF;
    }

    return pixels;
  }

  private string WriteCover(int width, int height, string name = "cover.png")
  {
    string path = PathIn(name);
    _fake.SavePng(new RgbaImage(width, height, SolidPixels(width, height)), path);
    return path;
  }

  private EncryptedMessage Encrypt(string message) =>
    _crypto.Encrypt(message, Password);

  private static byte[] BuildHeader(byte version, ulong payloadLength)
  {
    byte[] header = new byte[SteganographyService.HeaderSize];
    "STEG"u8.CopyTo(header);
    header[4] = version;
    RandomNumberGenerator.Fill(header.AsSpan(5, 16)); // salt
    RandomNumberGenerator.Fill(header.AsSpan(21, 16)); // iv
    BinaryPrimitives.WriteUInt64BigEndian(
      header.AsSpan(37, 8), payloadLength);
    return header;
  }

  private string WriteImageWithHeader(byte version, ulong payloadLength)
  {
    RgbaImage image = new(64, 64, SolidPixels(64, 64, 0));
    LsbWriter.WriteBits(image, BuildHeader(version, payloadLength));
    string path = PathIn("crafted.png");
    _fake.SavePng(image, path);
    return path;
  }

  [Fact]
  public void EmbedExtract_RoundTripsMessage()
  {
    string cover = WriteCover(64, 64);
    string output = PathIn("hidden.png");
    const string message = "the quick brown fox jumps over the lazy dog";

    using (EncryptedMessage encrypted = Encrypt(message))
    {
      _service.Embed(cover, output, encrypted);
    }

    using EncryptedMessage extracted = _service.Extract(output);
    Assert.Equal(message, _crypto.Decrypt(extracted, Password));
  }

  [Fact]
  public void EmbedExtract_SkiaSharpBackend_RoundTripsThroughRealPng()
  {
    var skia = new SkiaSharpImageAdapter();
    var service = new SteganographyService(skia);

    string cover = PathIn("skia-cover.png");
    string output = PathIn("skia-hidden.png");
    skia.SavePng(new RgbaImage(64, 64, SolidPixels(64, 64)), cover);

    const string message = "payload survives a real PNG encode/decode";
    using (EncryptedMessage encrypted = _crypto.Encrypt(message, Password))
    {
      service.Embed(cover, output, encrypted);
    }

    using EncryptedMessage extracted = service.Extract(output);
    Assert.Equal(message, _crypto.Decrypt(extracted, Password));
  }

  [Fact]
  public void EmbedExtract_LargePayload_UsesParallelBitPaths()
  {
    // ~30K random-ish chars -> ciphertext well above the 64 Kbit parallel threshold.
    Random random = new(42);
    const string alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    string message = new string(
      Enumerable.Range(0, 30_000)
        .Select(_ => alphabet[random.Next(alphabet.Length)])
        .ToArray());

    string cover = WriteCover(256, 256);
    string output = PathIn("large.png");

    using (EncryptedMessage encrypted = Encrypt(message))
    {
      _service.Embed(cover, output, encrypted);
    }

    using EncryptedMessage extracted = _service.Extract(output);
    Assert.Equal(message, _crypto.Decrypt(extracted, Password));
  }

  [Theory]
  [InlineData(1, 1, 3)]
  [InlineData(640, 480, 921600)]
  public void GetCapacity_ComputesRgbBits(int width, int height, long expectedBits)
  {
    Assert.Equal(expectedBits, SteganographyService.GetCapacityBits(width, height));
    Assert.Equal(expectedBits / 8, SteganographyService.GetCapacityBytes(width, height));
  }

  [Theory]
  [InlineData(0, 10)]
  [InlineData(10, 0)]
  [InlineData(-1, 10)]
  public void GetCapacity_InvalidDimensions_Throw(int width, int height)
  {
    Assert.Throws<ArgumentOutOfRangeException>(() => SteganographyService.GetCapacityBits(width, height));
  }

  [Fact]
  public void Embed_MissingCoverFile_ThrowsFileNotFound()
  {
    using EncryptedMessage encrypted = Encrypt("msg");

    Assert.Throws<FileNotFoundException>(() => _service.Embed(PathIn("nope.png"), PathIn("out.png"), encrypted));
  }

  [Fact]
  public void Embed_OutputOverwritesCover_ThrowsArgument()
  {
    string cover = WriteCover(8, 8);
    using EncryptedMessage encrypted = Encrypt("msg");

    Assert.Throws<ArgumentException>(() => _service.Embed(cover, cover, encrypted));
  }

  [Fact]
  public void Embed_OutputWithoutPngExtension_ThrowsArgument()
  {
    string cover = WriteCover(8, 8);
    using EncryptedMessage encrypted = Encrypt("msg");

    Assert.Throws<ArgumentException>(() => _service.Embed(cover, PathIn("out.jpg"), encrypted));
  }

  [Fact]
  public void Embed_MissingOutputDirectory_ThrowsDirectoryNotFound()
  {
    string cover = WriteCover(8, 8);
    using EncryptedMessage encrypted = Encrypt("msg");

    Assert.Throws<DirectoryNotFoundException>(() => _service.Embed(
      cover, Path.Combine(_directory, "missing", "out.png"), encrypted));
  }

  [Fact]
  public void Embed_InsufficientCapacity_ThrowsInvalidOperation()
  {
    string cover = WriteCover(1, 1); // 3 bits of capacity.
    using EncryptedMessage encrypted = Encrypt("msg");

    Assert.Throws<InvalidOperationException>(() => _service.Embed(cover, PathIn("out.png"), encrypted));
  }

  [Fact]
  public void Extract_MissingFile_ThrowsFileNotFound()
  {
    Assert.Throws<FileNotFoundException>(() => _service.Extract(PathIn("nope.png")));
  }

  [Fact]
  public void Extract_ImageTooSmallForHeader_ThrowsInvalidData()
  {
    string path = PathIn("tiny.png");
    _fake.SavePng(new RgbaImage(1, 1, SolidPixels(1, 1)), path);

    Assert.Throws<InvalidDataException>(() => _service.Extract(path));
  }

  [Fact]
  public void Extract_NoMagicBytes_ThrowsInvalidData()
  {
    // 32x32 zeroed image: enough bits for the 45-byte header, no STEG magic.
    string path = PathIn("blank.png");
    _fake.SavePng(new RgbaImage(32, 32, new byte[32 * 32 * 4]), path);

    Assert.Throws<InvalidDataException>(() => _service.Extract(path));
  }

  [Fact]
  public void Extract_UnsupportedVersion_ThrowsInvalidData()
  {
    string path = WriteImageWithHeader(version: 3, payloadLength: 48);

    Assert.Throws<InvalidDataException>(() => _service.Extract(path));
  }

  [Fact]
  public void Extract_PayloadLengthExceedsCapacity_ThrowsInvalidData()
  {
    // 64x64 image holds 1536 bytes total; header takes 45, so a valid-shape
    // payload of 1504 bytes (1472 ciphertext = 92 AES blocks + 32 tag) cannot fit.
    string path = WriteImageWithHeader(version: 2, payloadLength: 1504);

    InvalidDataException ex = Assert.Throws<InvalidDataException>(() => _service.Extract(path));
    Assert.Contains("declared", ex.Message);
  }

  [Fact]
  public void Extract_InvalidPayloadShape_ThrowsInvalidData()
  {
    // 47-byte payload -> 15-byte ciphertext: below one AES block.
    string path = WriteImageWithHeader(version: 2, payloadLength: 47);

    InvalidDataException ex = Assert.Throws<InvalidDataException>(() => _service.Extract(path));
    Assert.Contains("invalid length", ex.Message);
  }

  [Fact]
  public void Extract_PayloadLengthTooLarge_ThrowsInvalidData()
  {
    string path = WriteImageWithHeader(version: 2, payloadLength: ulong.MaxValue);

    InvalidDataException ex = Assert.Throws<InvalidDataException>(() => _service.Extract(path));
    Assert.Contains("too large", ex.Message);
  }
}
