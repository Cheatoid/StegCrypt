using System.Security.Cryptography;

namespace StegCrypt.Tests;

public class ThrowHelperTests
{
  [Fact]
  public void Factories_ReturnCorrectExceptionTypes()
  {
    Assert.IsType<ArgumentException>(ThrowHelper.ArgumentException("msg"));
    Assert.IsType<ArgumentOutOfRangeException>(ThrowHelper.ArgumentOutOfRange());
    Assert.IsType<FileNotFoundException>(ThrowHelper.FileNotFound("msg"));
    Assert.IsType<DirectoryNotFoundException>(ThrowHelper.DirectoryNotFound("msg"));
    Assert.IsType<InvalidDataException>(ThrowHelper.InvalidData("msg"));
    Assert.IsType<InvalidOperationException>(ThrowHelper.InvalidOperation("msg"));
    Assert.IsType<CryptographicException>(ThrowHelper.Cryptographic("msg"));
    Assert.IsType<IOException>(ThrowHelper.IO("msg"));
  }

  [Fact]
  public void ThrowMethods_ThrowCorrectExceptionTypes()
  {
    Assert.Throws<ArgumentException>(() => ThrowHelper.ThrowArgumentException("msg"));
    Assert.Throws<ArgumentOutOfRangeException>(() => ThrowHelper.ThrowArgumentOutOfRange());
    Assert.Throws<FileNotFoundException>(() => ThrowHelper.ThrowFileNotFound("msg"));
    Assert.Throws<DirectoryNotFoundException>(() => ThrowHelper.ThrowDirectoryNotFound("msg"));
    Assert.Throws<InvalidDataException>(() => ThrowHelper.ThrowInvalidData("msg"));
    Assert.Throws<InvalidOperationException>(() => ThrowHelper.ThrowInvalidOperation("msg"));
    Assert.Throws<CryptographicException>(() => ThrowHelper.ThrowCryptographic("msg"));
    Assert.Throws<IOException>(() => ThrowHelper.ThrowIO("msg"));
  }

  [Fact]
  public void Factories_PreserveMessages()
  {
    Assert.Equal("boom", ThrowHelper.InvalidData("boom").Message);
    Assert.Equal("f", ThrowHelper.FileNotFound("m", "f").FileName);
  }
}
