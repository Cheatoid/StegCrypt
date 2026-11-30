namespace StegCrypt.Imaging;

/// <summary>
/// A tightly packed, unpremultiplied RGBA8 raster used between image adapters
/// and the backend-independent steganography algorithm.
/// </summary>
public sealed class RgbaImage
{
  /// <summary>Gets the image width in pixels.</summary>
  public int Width { get; }

  /// <summary>Gets the image height in pixels.</summary>
  public int Height { get; }

  /// <summary>Gets the number of bytes between the start of consecutive rows.</summary>
  public int Stride { get; }

  /// <summary>Gets the number of RGB-embeddable channel bits.</summary>
  public long RgbCapacityBits => checked((long)Width * Height * 3L);

  /// <summary>
  /// Gets the backing buffer. Pixels are laid out as R, G, B, A for each pixel.
  /// The buffer is intentionally internal so all consumers share the same format.
  /// </summary>
  internal byte[] PixelData { get; }

  /// <summary>Creates an image from a canonical RGBA8 buffer.</summary>
  /// <param name="width">Image width.</param>
  /// <param name="height">Image height.</param>
  /// <param name="pixelData">Tightly packed RGBA8 pixels.</param>
  public RgbaImage(int width, int height, byte[] pixelData)
  {
    ArgumentOutOfRangeException.ThrowIfNegativeOrZero(width);
    ArgumentOutOfRangeException.ThrowIfNegativeOrZero(height);
    ArgumentNullException.ThrowIfNull(pixelData);

    int stride = checked(width * 4);
    int requiredLength = checked(stride * height);

    if (pixelData.Length != requiredLength)
    {
      throw new ArgumentException(
          $"RGBA buffer length must be exactly {requiredLength:N0} bytes.",
          nameof(pixelData));
    }

    Width = width;
    Height = height;
    Stride = stride;
    PixelData = pixelData;
  }

  /// <summary>Gets a mutable span for one image row.</summary>
  public Span<byte> GetRowSpan(int y)
  {
    if ((uint)y >= (uint)Height)
    {
      throw new ArgumentOutOfRangeException(nameof(y));
    }

    return PixelData.AsSpan(checked(y * Stride), Stride);
  }

  /// <summary>Gets a read-only span for one image row.</summary>
  public ReadOnlySpan<byte> GetReadOnlyRowSpan(int y)
  {
    if ((uint)y >= (uint)Height)
    {
      throw new ArgumentOutOfRangeException(nameof(y));
    }

    return PixelData.AsSpan(checked(y * Stride), Stride);
  }
}
