using StegCrypt.Imaging;

namespace StegCrypt.Tests;

public class RgbaImageTests
{
  private static byte[] Pixels(int width, int height) => new byte[width * height * 4];

  [Theory]
  [InlineData(0, 4)]
  [InlineData(-1, 4)]
  [InlineData(4, 0)]
  [InlineData(4, -2)]
  public void Constructor_InvalidDimensions_Throw(int width, int height)
  {
    Assert.Throws<ArgumentOutOfRangeException>(() => new RgbaImage(width, height, new byte[16]));
  }

  [Fact]
  public void Constructor_NullPixelData_Throws()
  {
    Assert.Throws<ArgumentNullException>(() => new RgbaImage(2, 2, null!));
  }

  [Theory]
  [InlineData(1)] // too short
  [InlineData(63)] // one byte short of 4x4x4=64
  [InlineData(65)] // one byte too long
  public void Constructor_WrongBufferLength_Throws(int length)
  {
    Assert.Throws<ArgumentException>(() => new RgbaImage(4, 4, new byte[length]));
  }

  [Fact]
  public void Constructor_SetsDimensionsAndCapacity()
  {
    RgbaImage image = new(3, 2, Pixels(3, 2));

    Assert.Equal(3, image.Width);
    Assert.Equal(2, image.Height);
    Assert.Equal(12, image.Stride);
    Assert.Equal(18, image.RgbCapacityBits);
  }

  [Theory]
  [InlineData(-1)]
  [InlineData(2)] // height is 2, valid y: 0..1
  [InlineData(100)]
  public void GetRowSpan_OutOfRange_Throws(int y)
  {
    RgbaImage image = new(4, 2, Pixels(4, 2));

    Assert.Throws<ArgumentOutOfRangeException>(() => image.GetRowSpan(y));
  }

  [Fact]
  public void GetRowSpan_ReturnsMutableRow()
  {
    byte[] pixels = Pixels(2, 2);
    RgbaImage image = new(2, 2, pixels);

    image.GetRowSpan(1)[0] = 0xAB;

    Assert.Equal(0xAB, pixels[8]); // Row 1 starts at stride 8.
  }

  [Fact]
  public void GetReadOnlyRowSpan_ReturnsRowSlice()
  {
    byte[] pixels = Pixels(2, 2);
    pixels[9] = 0xCD;
    RgbaImage image = new(2, 2, pixels);

    Assert.Equal(0xCD, image.GetReadOnlyRowSpan(1)[1]);
  }
}
