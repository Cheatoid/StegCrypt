using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace StegCrypt.Security;

/// <summary>
/// Compresses UTF-8 messages with DEFLATE and protects them using
/// AES-256-CBC/PKCS7 with encrypt-then-MAC authentication.
/// </summary>
public sealed class CryptoService
{
  /// <summary>AES block and IV size in bytes.</summary>
  public const int AesBlockSizeBytes = 16;

  /// <summary>HMAC-SHA256 authentication tag size in bytes.</summary>
  public const int AuthenticationTagSize = 32;

  private static readonly byte[] MacContext =
      Encoding.ASCII.GetBytes("StegCrypt|format-v2|encrypt-then-mac");

  private static readonly UTF8Encoding StrictUtf8 = new(
      encoderShouldEmitUTF8Identifier: false,
      throwOnInvalidBytes: true);

  /// <summary>Gets the configured maximum decompressed message size.</summary>
  public int MaximumDecompressedBytes { get; }

  /// <summary>Gets the DEFLATE compression level.</summary>
  public CompressionLevel Compression { get; }

  /// <summary>
  /// Creates the cryptography service.
  /// </summary>
  /// <param name="compressionLevel">DEFLATE compression level.</param>
  /// <param name="maximumDecompressedBytes">
  /// Maximum decompressed plaintext size. Defaults to 64 MiB.
  /// </param>
  public CryptoService(
      CompressionLevel compressionLevel = CompressionLevel.Optimal,
      int maximumDecompressedBytes = 64 * 1024 * 1024)
  {
    if (maximumDecompressedBytes <= 0)
    {
      throw new ArgumentOutOfRangeException(nameof(maximumDecompressedBytes));
    }

    Compression = compressionLevel;
    MaximumDecompressedBytes = maximumDecompressedBytes;
  }

  /// <summary>
  /// UTF-8 encodes and DEFLATE-compresses a message, then encrypts it.
  /// A fresh 16-byte salt and 16-byte IV are generated for every call.
  /// </summary>
  public EncryptedMessage Encrypt(string message, string password)
  {
    ArgumentException.ThrowIfNullOrEmpty(message);
    ArgumentException.ThrowIfNullOrEmpty(password);

    byte[] salt = RandomNumberGenerator.GetBytes(KeyDerivation.SaltSize);
    byte[] iv = RandomNumberGenerator.GetBytes(AesBlockSizeBytes);

    byte[]? plaintext = null;
    byte[]? compressed = null;
    byte[]? ciphertext = null;
    byte[]? tag = null;
    byte[]? combined = null;
    bool ownershipTransferred = false;

    try
    {
      plaintext = StrictUtf8.GetBytes(message);
      compressed = Compress(plaintext);

      using KeyMaterial keys = KeyDerivation.DeriveKeys(password, salt);
      using Aes aes = Aes.Create();

      aes.KeySize = 256;
      aes.BlockSize = 128;
      aes.Mode = CipherMode.CBC;
      aes.Padding = PaddingMode.PKCS7;
      aes.Key = keys.EncryptionKey;
      aes.IV = iv;

      using ICryptoTransform encryptor = aes.CreateEncryptor();
      ciphertext = encryptor.TransformFinalBlock(
          compressed, 0, compressed.Length);

      tag = ComputeAuthenticationTag(
          keys.AuthenticationKey, salt, iv, ciphertext);

      combined = new byte[checked(ciphertext.Length + tag.Length)];
      Buffer.BlockCopy(ciphertext, 0, combined, 0, ciphertext.Length);
      Buffer.BlockCopy(tag, 0, combined, ciphertext.Length, tag.Length);

      EncryptedMessage result = new(salt, iv, combined);
      ownershipTransferred = true;
      return result;
    }
    finally
    {
      Zero(plaintext);
      Zero(compressed);
      Zero(ciphertext);
      Zero(tag);

      if (!ownershipTransferred)
      {
        Zero(salt);
        Zero(iv);
        Zero(combined);
      }
    }
  }

  /// <summary>
  /// Authenticates, decrypts, decompresses, and UTF-8 decodes a payload.
  /// </summary>
  /// <exception cref="CryptographicException">
  /// The password is incorrect or the payload has been modified.
  /// </exception>
  /// <exception cref="InvalidDataException">
  /// The authenticated compressed data is invalid or too large.
  /// </exception>
  public string Decrypt(EncryptedMessage encryptedMessage, string password)
  {
    ArgumentNullException.ThrowIfNull(encryptedMessage);
    ArgumentException.ThrowIfNullOrEmpty(password);
    encryptedMessage.ThrowIfDisposed();

    byte[] salt = encryptedMessage.SaltBytes;
    byte[] iv = encryptedMessage.IVBytes;
    byte[] data = encryptedMessage.DataBytes;

    if (salt.Length != KeyDerivation.SaltSize)
    {
      throw new InvalidDataException("Invalid salt length.");
    }

    if (iv.Length != AesBlockSizeBytes)
    {
      throw new InvalidDataException("Invalid AES IV length.");
    }

    int ciphertextLength = data.Length - AuthenticationTagSize;
    if (ciphertextLength < AesBlockSizeBytes ||
        ciphertextLength % AesBlockSizeBytes != 0)
    {
      throw new InvalidDataException("Invalid ciphertext length.");
    }

    using KeyMaterial keys = KeyDerivation.DeriveKeys(password, salt);
    byte[] expectedTag = ComputeAuthenticationTag(
        keys.AuthenticationKey,
        salt,
        iv,
        data.AsSpan(0, ciphertextLength));

    byte[]? compressed = null;
    byte[]? plaintext = null;

    try
    {
      ReadOnlySpan<byte> suppliedTag =
          data.AsSpan(ciphertextLength, AuthenticationTagSize);

      // Verify integrity before CBC decryption to avoid a padding oracle.
      if (!CryptographicOperations.FixedTimeEquals(expectedTag, suppliedTag))
      {
        throw new CryptographicException(
            "Authentication failed. The password is incorrect or the image payload was modified.");
      }

      using Aes aes = Aes.Create();
      aes.KeySize = 256;
      aes.BlockSize = 128;
      aes.Mode = CipherMode.CBC;
      aes.Padding = PaddingMode.PKCS7;
      aes.Key = keys.EncryptionKey;
      aes.IV = iv;

      try
      {
        using ICryptoTransform decryptor = aes.CreateDecryptor();
        compressed = decryptor.TransformFinalBlock(
            data, 0, ciphertextLength);
      }
      catch (CryptographicException ex)
      {
        throw new InvalidDataException(
            "The authenticated ciphertext could not be decrypted.", ex);
      }

      plaintext = Decompress(compressed);

      try
      {
        return StrictUtf8.GetString(plaintext);
      }
      catch (DecoderFallbackException ex)
      {
        throw new InvalidDataException(
            "The decrypted message is not valid UTF-8.", ex);
      }
    }
    finally
    {
      CryptographicOperations.ZeroMemory(expectedTag);
      Zero(compressed);
      Zero(plaintext);
    }
  }

  private byte[] Compress(byte[] input)
  {
    using MemoryStream output = new();
    using (DeflateStream deflate = new(
        output, Compression, leaveOpen: true))
    {
      deflate.Write(input, 0, input.Length);
    }

    return output.ToArray();
  }

  private byte[] Decompress(byte[] input)
  {
    using MemoryStream source = new(input, writable: false);
    using DeflateStream deflate = new(source, CompressionMode.Decompress);
    using MemoryStream output = new();
    byte[] buffer = new byte[81920];

    try
    {
      while (true)
      {
        int read = deflate.Read(buffer, 0, buffer.Length);
        if (read == 0)
        {
          break;
        }

        if (output.Length > MaximumDecompressedBytes - (long)read)
        {
          throw new InvalidDataException(
              $"The decompressed message exceeds the configured limit of {MaximumDecompressedBytes:N0} bytes.");
        }

        output.Write(buffer, 0, read);
      }

      return output.ToArray();
    }
    finally
    {
      CryptographicOperations.ZeroMemory(buffer);
    }
  }

  private static byte[] ComputeAuthenticationTag(
      byte[] authenticationKey,
      ReadOnlySpan<byte> salt,
      ReadOnlySpan<byte> iv,
      ReadOnlySpan<byte> ciphertext)
  {
    using IncrementalHash hmac = IncrementalHash.CreateHMAC(
        HashAlgorithmName.SHA256, authenticationKey);

    hmac.AppendData(MacContext);
    hmac.AppendData(salt);
    hmac.AppendData(iv);
    hmac.AppendData(ciphertext);
    return hmac.GetHashAndReset();
  }

  private static void Zero(byte[]? bytes)
  {
    if (bytes is not null)
    {
      CryptographicOperations.ZeroMemory(bytes);
    }
  }
}
