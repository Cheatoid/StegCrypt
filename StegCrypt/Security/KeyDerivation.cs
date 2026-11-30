using System.Security.Cryptography;
using System.Text;

namespace StegCrypt.Security;

/// <summary>
/// Derives independent AES and HMAC keys using PBKDF2-HMAC-SHA256.
/// </summary>
internal static class KeyDerivation
{
  /// <summary>The PBKDF2 iteration count used by format version 2.</summary>
  internal const int Iterations = 600_000;

  /// <summary>The salt size in bytes.</summary>
  internal const int SaltSize = 16;

  /// <summary>The AES-256 key size in bytes.</summary>
  internal const int EncryptionKeySize = 32;

  /// <summary>The HMAC-SHA256 key size in bytes.</summary>
  internal const int AuthenticationKeySize = 32;

  private static readonly UTF8Encoding PasswordEncoding = new(
      encoderShouldEmitUTF8Identifier: false,
      throwOnInvalidBytes: true);

  /// <summary>
  /// Derives 64 bytes using PBKDF2-HMAC-SHA256 and splits them into
  /// independent 32-byte AES and HMAC keys.
  /// </summary>
  /// <param name="password">The user-provided password.</param>
  /// <param name="salt">A cryptographically random salt.</param>
  /// <returns>Disposable key material.</returns>
  internal static KeyMaterial DeriveKeys(
      string password,
      ReadOnlySpan<byte> salt)
  {
    ArgumentException.ThrowIfNullOrEmpty(password);

    if (salt.Length != SaltSize)
    {
      throw new ArgumentException(
          $"The salt must be exactly {SaltSize} bytes.",
          nameof(salt));
    }

    byte[] passwordBytes = PasswordEncoding.GetBytes(password);
    byte[]? derived = null;

    try
    {
      // 32 bytes for AES-256 and 32 independent bytes for HMAC-SHA256.
      derived = Rfc2898DeriveBytes.Pbkdf2(
          passwordBytes,
          salt,
          Iterations,
          HashAlgorithmName.SHA256,
          EncryptionKeySize + AuthenticationKeySize);

      byte[] encryptionKey = derived[..EncryptionKeySize];
      byte[] authenticationKey = derived[EncryptionKeySize..];

      return new KeyMaterial(encryptionKey, authenticationKey);
    }
    finally
    {
      CryptographicOperations.ZeroMemory(passwordBytes);

      if (derived is not null)
      {
        CryptographicOperations.ZeroMemory(derived);
      }
    }
  }
}

/// <summary>Owns derived key bytes and clears them when disposed.</summary>
internal sealed class KeyMaterial : IDisposable
{
  /// <summary>Gets the 32-byte AES key.</summary>
  internal byte[] EncryptionKey { get; }

  /// <summary>Gets the 32-byte HMAC key.</summary>
  internal byte[] AuthenticationKey { get; }

  internal KeyMaterial(byte[] encryptionKey, byte[] authenticationKey)
  {
    EncryptionKey = encryptionKey;
    AuthenticationKey = authenticationKey;
  }

  /// <inheritdoc />
  public void Dispose()
  {
    CryptographicOperations.ZeroMemory(EncryptionKey);
    CryptographicOperations.ZeroMemory(AuthenticationKey);
  }
}
