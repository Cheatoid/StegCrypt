using System.Security.Cryptography;
using StegCrypt.Imaging;
using StegCrypt.Security;

namespace StegCrypt.Tests;

public class RoundTripVerifierTests : IDisposable
{
  private const string Password = "verifier-password";

  private readonly string _directory;
  private readonly FakeImageAdapter _fake = new();

  public RoundTripVerifierTests()
  {
    _directory = Path.Combine(
      Path.GetTempPath(), "stegcrypt-tests-" + Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(_directory);
  }

  public void Dispose()
  {
    if (Directory.Exists(_directory))
    {
      Directory.Delete(_directory, recursive: true);
    }
  }

  private string WriteStegoImage(string message)
  {
    var crypto = new CryptoService();
    var service = new SteganographyService(_fake);

    string cover = Path.Combine(_directory, "cover.png");
    string outputPath = Path.Combine(_directory, "hidden.png");

    byte[] pixels = new byte[64 * 64 * 4];
    for (int i = 0; i < pixels.Length; i += 4)
    {
      pixels[i] = 0x80;
      pixels[i + 1] = 0x40;
      pixels[i + 2] = 0xC0;
      pixels[i + 3] = 0xFF;
    }

    _fake.SavePng(new RgbaImage(64, 64, pixels), cover);

    using EncryptedMessage encrypted = crypto.Encrypt(message, Password);
    service.Embed(cover, outputPath, encrypted);
    return outputPath;
  }

  [Fact]
  public void Verify_MatchingMessage_DoesNotThrow()
  {
    string output = WriteStegoImage("round trip");
    var crypto = new CryptoService();
    var service = new SteganographyService(_fake);

    RoundTripVerifier.Verify(service, crypto, output, "round trip", Password);
  }

  [Fact]
  public void Verify_MismatchedMessage_ThrowsInvalidData()
  {
    string output = WriteStegoImage("original");
    var crypto = new CryptoService();
    var service = new SteganographyService(_fake);

    Assert.Throws<InvalidDataException>(() => RoundTripVerifier.Verify(service, crypto, output, "tampered", Password));
  }

  [Fact]
  public void Verify_WrongPassword_PropagatesAuthFailure()
  {
    string output = WriteStegoImage("secret");
    var crypto = new CryptoService();
    var service = new SteganographyService(_fake);

    Assert.ThrowsAny<CryptographicException>(() => RoundTripVerifier.Verify(service, crypto, output, "secret", "bad-password"));
  }
}
