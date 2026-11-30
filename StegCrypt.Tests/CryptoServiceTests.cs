using System.Security.Cryptography;
using StegCrypt.Security;

namespace StegCrypt.Tests;

public class CryptoServiceTests
{
  private readonly CryptoService _crypto = new();

  [Theory]
  [InlineData("Hello, StegCrypt!")]
  [InlineData("Unicode: Héllo wörld, , emoji-free text")]
  [InlineData(" line1\nline2\ttabbed ")]
  public void EncryptDecrypt_RoundTripsMessage(string message)
  {
    using EncryptedMessage encrypted = _crypto.Encrypt(message, "correct horse battery staple");
    string decrypted = _crypto.Decrypt(encrypted, "correct horse battery staple");

    Assert.Equal(message, decrypted);
  }

  [Fact]
  public void Encrypt_ProducesFreshSaltAndIv()
  {
    using EncryptedMessage first = _crypto.Encrypt("same message", "pw");
    using EncryptedMessage second = _crypto.Encrypt("same message", "pw");

    Assert.False(first.Salt.ToArray().SequenceEqual(second.Salt.ToArray()));
    Assert.False(first.IV.ToArray().SequenceEqual(second.IV.ToArray()));
    Assert.False(first.Data.ToArray().SequenceEqual(second.Data.ToArray()));
  }

  [Fact]
  public void Decrypt_WrongPassword_ThrowsCryptographicException()
  {
    using EncryptedMessage encrypted = _crypto.Encrypt("secret", "right-password");

    Assert.Throws<CryptographicException>(() => _crypto.Decrypt(encrypted, "wrong-password"));
  }

  [Fact]
  public void Decrypt_TamperedCiphertext_ThrowsCryptographicException()
  {
    using EncryptedMessage encrypted = _crypto.Encrypt("secret", "pw");
    byte[] tampered = encrypted.Data.ToArray();
    tampered[0] ^= 0xFF;

    using var forged = new EncryptedMessage(
      encrypted.Salt.ToArray(), encrypted.IV.ToArray(), tampered);

    Assert.Throws<CryptographicException>(() => _crypto.Decrypt(forged, "pw"));
  }

  [Fact]
  public void Decrypt_TamperedTag_ThrowsCryptographicException()
  {
    using EncryptedMessage encrypted = _crypto.Encrypt("secret", "pw");
    byte[] tampered = encrypted.Data.ToArray();
    tampered[^1] ^= 0x01; // Last byte belongs to the HMAC tag.

    using var forged = new EncryptedMessage(
      encrypted.Salt.ToArray(), encrypted.IV.ToArray(), tampered);

    Assert.Throws<CryptographicException>(() => _crypto.Decrypt(forged, "pw"));
  }

  [Fact]
  public void Decrypt_TruncatedPayload_ThrowsInvalidData()
  {
    using EncryptedMessage encrypted = _crypto.Encrypt("secret", "pw");
    // 40 bytes total -> 8-byte ciphertext region: below one AES block.
    byte[] truncated = encrypted.Data.ToArray()[..40];

    using var forged = new EncryptedMessage(
      encrypted.Salt.ToArray(), encrypted.IV.ToArray(), truncated);

    Assert.Throws<InvalidDataException>(() => _crypto.Decrypt(forged, "pw"));
  }

  [Theory]
  [InlineData(0)]
  [InlineData(-1)]
  public void Constructor_NonPositiveDecompressionLimit_Throws(int limit)
  {
    Assert.Throws<ArgumentOutOfRangeException>(() => new CryptoService(maximumDecompressedBytes: limit));
  }

  [Fact]
  public void Decrypt_RejectsMalformedSaltLength()
  {
    using var forged = new EncryptedMessage(new byte[8], new byte[16], new byte[48]);

    Assert.Throws<InvalidDataException>(() => _crypto.Decrypt(forged, "pw"));
  }

  [Fact]
  public void Decrypt_RejectsMalformedIvLength()
  {
    using var forged = new EncryptedMessage(new byte[16], new byte[8], new byte[48]);

    Assert.Throws<InvalidDataException>(() => _crypto.Decrypt(forged, "pw"));
  }

  [Fact]
  public void Decrypt_RejectsTooShortCiphertext()
  {
    // Tag only: ciphertext length 0 is below one AES block.
    using var forged = new EncryptedMessage(new byte[16], new byte[16], new byte[32]);

    Assert.Throws<InvalidDataException>(() => _crypto.Decrypt(forged, "pw"));
  }

  [Fact]
  public void Decrypt_EnforcesDecompressionLimit()
  {
    // A highly compressible message expands far beyond the configured limit.
    string bigMessage = new('a', 200_000);
    using EncryptedMessage encrypted = _crypto.Encrypt(bigMessage, "pw");

    CryptoService limited = new(maximumDecompressedBytes: 1024);

    Assert.Throws<InvalidDataException>(() => limited.Decrypt(encrypted, "pw"));
  }

  [Fact]
  public void Encrypt_EmptyMessage_Throws()
  {
    Assert.Throws<ArgumentException>(() => _crypto.Encrypt("", "pw"));
  }

  [Fact]
  public void Encrypt_EmptyPassword_Throws()
  {
    Assert.Throws<ArgumentException>(() => _crypto.Encrypt("msg", ""));
  }
}
