using StegCrypt.Security;

namespace StegCrypt.Tests;

public class EncryptedMessageTests
{
  private static EncryptedMessage Create() =>
    new(new byte[] { 1, 2, 3 }, new byte[16], new byte[48]);

  [Fact]
  public void Properties_ExposeSaltIvAndData()
  {
    using EncryptedMessage message = Create();

    Assert.Equal(new byte[] { 1, 2, 3 }, message.Salt.ToArray());
    Assert.Equal(16, message.IV.Length);
    Assert.Equal(48, message.Data.Length);
  }

  [Fact]
  public void Dispose_IsIdempotent()
  {
    EncryptedMessage message = Create();
    message.Dispose();

    message.Dispose(); // Must not throw.
  }

  [Fact]
  public void Accessors_AfterDispose_ThrowObjectDisposed()
  {
    EncryptedMessage message = Create();
    message.Dispose();

    Assert.Throws<ObjectDisposedException>(() => { _ = message.Salt; });
    Assert.Throws<ObjectDisposedException>(() => { _ = message.IV; });
    Assert.Throws<ObjectDisposedException>(() => { _ = message.Data; });
  }
}
