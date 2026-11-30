using StegCrypt.Imaging;
using StegCrypt.Security;

namespace StegCrypt;

/// <summary>
/// Ensures encode correctness by verifying that a freshly written stego image
/// decodes back to the exact input secret message.
/// </summary>
internal static class RoundTripVerifier
{
  /// <summary>
  /// Extracts and decrypts the payload from <paramref name="stegoImagePath"/>
  /// and compares it ordinally with <paramref name="inputMessage"/>.
  /// Authentication and decoding failures propagate to the caller.
  /// </summary>
  /// <exception cref="InvalidDataException">
  /// The decoded message does not exactly match the input secret message.
  /// </exception>
  internal static void Verify(
      SteganographyService steganography,
      CryptoService crypto,
      string stegoImagePath,
      string inputMessage,
      string password)
  {
    using EncryptedMessage extracted = steganography.Extract(stegoImagePath);
    string decoded = crypto.Decrypt(extracted, password);

    if (!string.Equals(decoded, inputMessage, StringComparison.Ordinal))
    {
      throw new InvalidDataException(
          "Round-trip verification failed: the message decoded from the output image " +
          "does not match the input secret message.");
    }
  }
}
