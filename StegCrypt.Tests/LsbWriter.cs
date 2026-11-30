using StegCrypt.Imaging;

namespace StegCrypt.Tests;

/// <summary>
/// Writes raw bytes into the RGB LSBs of an RgbaImage using the same layout as
/// SteganographyService: MSB first, one bit per R/G/B channel in order.
/// Used to craft malformed headers for Extract error-path tests.
/// </summary>
internal static class LsbWriter
{
  public static void WriteBits(RgbaImage image, byte[] source)
  {
    byte[] pixels = image.PixelData;
    long bitIndex = 0;

    foreach (byte value in source)
    {
      for (int bit = 7; bit >= 0; bit--)
      {
        int pixelIndex = (int)(bitIndex / 3);
        int channel = (int)(bitIndex % 3);
        int offset = pixelIndex * 4 + channel;
        int payloadBit = (value >> bit) & 1;
        pixels[offset] = (byte)((pixels[offset] & 0xFE) | payloadBit);
        bitIndex++;
      }
    }
  }
}
