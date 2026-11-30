using System.Runtime.InteropServices;
using SkiaSharp;

namespace StegCrypt.Imaging;

/// <summary>
/// Image adapter backed by SkiaSharp. SkiaSharp is StegCrypt's default backend.
/// Pixel data is decoded and encoded as RGBA8888 with unpremultiplied alpha,
/// avoiding platform-dependent byte ordering and alpha-premultiplication changes.
/// </summary>
public sealed class SkiaSharpImageAdapter : IImageAdapter
{
  /// <inheritdoc />
  public string Name => "SkiaSharp";

  /// <inheritdoc />
  public RgbaImage Load(string path)
  {
    ArgumentException.ThrowIfNullOrWhiteSpace(path);

    if (!File.Exists(path))
    {
      ThrowHelper.ThrowFileNotFound("The image file does not exist.", path);
    }

    SKImageInfo bounds = SKBitmap.DecodeBounds(path);
    if (bounds.Width <= 0 || bounds.Height <= 0)
    {
      ThrowHelper.ThrowInvalidData(
        $"SkiaSharp could not read image dimensions from '{path}'. The file may be unsupported or corrupted.");
    }

    SKImageInfo decodeInfo = new(
      bounds.Width,
      bounds.Height,
      SKColorType.Rgba8888,
      SKAlphaType.Unpremul);

    using SKBitmap bitmap = SKBitmap.Decode(path, decodeInfo)
                            ?? throw new InvalidDataException(
                              $"SkiaSharp could not decode '{path}'. The image may be unsupported or corrupted.");

    if (bitmap.Width != bounds.Width || bitmap.Height != bounds.Height)
    {
      ThrowHelper.ThrowInvalidData(
        "The decoded image dimensions differ from the dimensions reported by the image decoder.");
    }

    int stride = checked(bitmap.Width * 4);
    int rowBytes = bitmap.RowBytes;
    if (rowBytes < stride || (long)rowBytes * bitmap.Height > int.MaxValue)
    {
      ThrowHelper.ThrowInvalidData("SkiaSharp returned an unsupported pixel row stride.");
    }

    IntPtr sourcePixels = bitmap.GetPixels();
    if (sourcePixels == IntPtr.Zero)
    {
      ThrowHelper.ThrowInvalidData("SkiaSharp did not allocate image pixel storage.");
    }

    byte[] pixels = new byte[checked(stride * bitmap.Height)];

    for (int y = 0; y < bitmap.Height; y++)
    {
      IntPtr sourceRow = IntPtr.Add(sourcePixels, checked(y * rowBytes));
      Marshal.Copy(sourceRow, pixels, checked(y * stride), stride);
    }

    return new RgbaImage(bitmap.Width, bitmap.Height, pixels);
  }

  /// <inheritdoc />
  public void SavePng(RgbaImage image, string path)
  {
    ArgumentNullException.ThrowIfNull(image);
    ArgumentException.ThrowIfNullOrWhiteSpace(path);

    SKImageInfo imageInfo = new(
      image.Width,
      image.Height,
      SKColorType.Rgba8888,
      SKAlphaType.Unpremul);

    using SKBitmap bitmap = new(imageInfo);
    IntPtr destinationPixels = bitmap.GetPixels();

    if (destinationPixels == IntPtr.Zero)
    {
      ThrowHelper.ThrowInvalidOperation("SkiaSharp could not allocate the output bitmap.");
    }

    int rowBytes = bitmap.RowBytes;
    if (rowBytes < image.Stride || (long)rowBytes * image.Height > int.MaxValue)
    {
      ThrowHelper.ThrowInvalidOperation("SkiaSharp returned an unsupported output row stride.");
    }

    for (int y = 0; y < image.Height; y++)
    {
      IntPtr destinationRow = IntPtr.Add(destinationPixels, checked(y * rowBytes));
      Marshal.Copy(image.PixelData, checked(y * image.Stride), destinationRow, image.Stride);
    }

    // Notify Skia that the bitmap's backing memory was modified directly.
    bitmap.NotifyPixelsChanged();

    using FileStream output = new(path, FileMode.Create, FileAccess.Write, FileShare.None);
    if (!bitmap.Encode(output, SKEncodedImageFormat.Png, quality: 100))
    {
      ThrowHelper.ThrowIO("SkiaSharp failed to encode the output image as PNG.");
    }
  }
}
