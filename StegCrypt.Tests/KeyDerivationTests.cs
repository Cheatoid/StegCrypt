using StegCrypt.Security;

namespace StegCrypt.Tests;

public class KeyDerivationTests
{
  private static readonly byte[] Salt = Enumerable.Range(0, KeyDerivation.SaltSize)
    .Select(i => (byte)i).ToArray();

  [Fact]
  public void DeriveKeys_IsDeterministicForSameInputs()
  {
    using KeyMaterial first = KeyDerivation.DeriveKeys("password", Salt);
    using KeyMaterial second = KeyDerivation.DeriveKeys("password", Salt);

    Assert.Equal(first.EncryptionKey, second.EncryptionKey);
    Assert.Equal(first.AuthenticationKey, second.AuthenticationKey);
  }

  [Fact]
  public void DeriveKeys_ProducesIndependentKeyHalves()
  {
    using KeyMaterial keys = KeyDerivation.DeriveKeys("password", Salt);

    Assert.Equal(KeyDerivation.EncryptionKeySize, keys.EncryptionKey.Length);
    Assert.Equal(KeyDerivation.AuthenticationKeySize, keys.AuthenticationKey.Length);
    Assert.False(keys.EncryptionKey.SequenceEqual(keys.AuthenticationKey));
  }

  [Fact]
  public void DeriveKeys_DifferentPasswords_ProduceDifferentKeys()
  {
    using KeyMaterial first = KeyDerivation.DeriveKeys("password-one", Salt);
    using KeyMaterial second = KeyDerivation.DeriveKeys("password-two", Salt);

    Assert.False(first.EncryptionKey.SequenceEqual(second.EncryptionKey));
  }

  [Fact]
  public void DeriveKeys_DifferentSalts_ProduceDifferentKeys()
  {
    byte[] otherSalt = Salt.ToArray();
    otherSalt[0] ^= 0xFF;

    using KeyMaterial first = KeyDerivation.DeriveKeys("password", Salt);
    using KeyMaterial second = KeyDerivation.DeriveKeys("password", otherSalt);

    Assert.False(first.EncryptionKey.SequenceEqual(second.EncryptionKey));
  }

  [Theory]
  [InlineData(0)]
  [InlineData(8)]
  [InlineData(15)]
  [InlineData(17)]
  [InlineData(32)]
  public void DeriveKeys_WrongSaltLength_Throws(int saltLength)
  {
    Assert.Throws<ArgumentException>(() => KeyDerivation.DeriveKeys("password", new byte[saltLength]));
  }

  [Theory]
  [InlineData("")]
  public void DeriveKeys_EmptyPassword_Throws(string password)
  {
    Assert.Throws<ArgumentException>(() => KeyDerivation.DeriveKeys(password, Salt));
  }

  [Fact]
  public void KeyMaterial_Dispose_ZeroesKeyBytes()
  {
    KeyMaterial keys = KeyDerivation.DeriveKeys("password", Salt);
    byte[] encryptionBefore = keys.EncryptionKey.ToArray();

    keys.Dispose();

    Assert.All(keys.EncryptionKey, b => Assert.Equal(0, b));
    Assert.All(keys.AuthenticationKey, b => Assert.Equal(0, b));
    Assert.False(keys.EncryptionKey.SequenceEqual(encryptionBefore));
  }
}
