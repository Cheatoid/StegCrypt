#if IMAGESHARP
using SixLabors.ImageSharp.PixelFormats;
using SixLabors.ImageSharp;

namespace StegCrypt.Imaging;

/// <summary>
/// Optional ImageSharp image adapter. It uses the same canonical RGBA8 buffer
/// as the SkiaSharp adapter, so both backends produce interoperable payloads.
/// </summary>
public sealed class ImageSharpImageAdapter : IImageAdapter
{
    /// <inheritdoc />
    public string Name => "ImageSharp";

    /// <inheritdoc />
    public RgbaImage Load(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        if (!File.Exists(path))
        {
            throw new FileNotFoundException("The image file does not exist.", path);
        }

        using Image<Rgba32> image = Image.Load<Rgba32>(path);

        int stride = checked(image.Width * 4);
        byte[] pixels = new byte[checked(stride * image.Height)];

        image.ProcessPixelRows(accessor =>
        {
            for (int y = 0; y < accessor.Height; y++)
            {
                Span<Rgba32> sourceRow = accessor.GetRowSpan(y);
                Span<byte> destinationRow = pixels.AsSpan(checked(y * stride), stride);

                for (int x = 0; x < sourceRow.Length; x++)
                {
                    Rgba32 pixel = sourceRow[x];
                    int offset = x * 4;
                    destinationRow[offset] = pixel.R;
                    destinationRow[offset + 1] = pixel.G;
                    destinationRow[offset + 2] = pixel.B;
                    destinationRow[offset + 3] = pixel.A;
                }
            }
        });

        return new RgbaImage(image.Width, image.Height, pixels);
    }

    /// <inheritdoc />
    public void SavePng(RgbaImage image, string path)
    {
        ArgumentNullException.ThrowIfNull(image);
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        using Image<Rgba32> output = new(image.Width, image.Height);

        output.ProcessPixelRows(accessor =>
        {
            for (int y = 0; y < accessor.Height; y++)
            {
                Span<Rgba32> destinationRow = accessor.GetRowSpan(y);
                ReadOnlySpan<byte> sourceRow = image.GetReadOnlyRowSpan(y);

                for (int x = 0; x < destinationRow.Length; x++)
                {
                    int offset = x * 4;
                    destinationRow[x] = new Rgba32(
                        sourceRow[offset],
                        sourceRow[offset + 1],
                        sourceRow[offset + 2],
                        sourceRow[offset + 3]);
                }
            }
        });

        output.SaveAsPng(path);
    }
}
#endif
