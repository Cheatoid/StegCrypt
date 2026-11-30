using System.Security.Cryptography;

namespace StegCrypt.Security;

/// <summary>
/// Contains the salt, IV, ciphertext, and authentication tag needed to
/// decrypt a message. Dispose this object when finished with it.
/// </summary>
public sealed class EncryptedMessage : IDisposable
{
  private bool _disposed;

  private readonly byte[] _salt;
  private readonly byte[] _iv;
  private readonly byte[] _data;

  /// <summary>Gets the PBKDF2 salt.</summary>
  public ReadOnlyMemory<byte> Salt
  {
    get
    {
      ThrowIfDisposed();
      return _salt;
    }
  }

  /// <summary>Gets the AES initialization vector.</summary>
  public ReadOnlyMemory<byte> IV
  {
    get
    {
      ThrowIfDisposed();
      return _iv;
    }
  }

  /// <summary>
  /// Gets the ciphertext followed by its 32-byte HMAC-SHA256 tag.
  /// </summary>
  public ReadOnlyMemory<byte> Data
  {
    get
    {
      ThrowIfDisposed();
      return _data;
    }
  }

  // Internal access is used only by the two services in this assembly.
  internal byte[] SaltBytes
  {
    get
    {
      ThrowIfDisposed();
      return _salt;
    }
  }

  internal byte[] IVBytes
  {
    get
    {
      ThrowIfDisposed();
      return _iv;
    }
  }

  internal byte[] DataBytes
  {
    get
    {
      ThrowIfDisposed();
      return _data;
    }
  }

  internal EncryptedMessage(byte[] salt, byte[] iv, byte[] data)
  {
    _salt = salt;
    _iv = iv;
    _data = data;
  }

  /// <summary>Clears all owned payload bytes.</summary>
  public void Dispose()
  {
    if (_disposed)
    {
      return;
    }

    CryptographicOperations.ZeroMemory(_salt);
    CryptographicOperations.ZeroMemory(_iv);
    CryptographicOperations.ZeroMemory(_data);
    _disposed = true;
  }

  internal void ThrowIfDisposed()
  {
    ObjectDisposedException.ThrowIf(_disposed, this);
  }
}
