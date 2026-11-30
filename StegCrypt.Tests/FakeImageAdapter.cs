using System.Text;
using StegCrypt.Imaging;

namespace StegCrypt.Tests;

/// <summary>
/// In-memory IImageAdapter stand-in that serializes RgbaImage to a simple
/// binary file so Embed/Extract can run without a real image codec.
/// </summary>
internal sealed class FakeImageAdapter : IImageAdapter
{
  public string Name => "Fake";

  public RgbaImage Load(string path)
  {
    using FileStream stream = File.OpenRead(path);
    using BinaryReader reader = new(stream, Encoding.UTF8, leaveOpen: false);
    int width = reader.ReadInt32();
    int height = reader.ReadInt32();
    byte[] pixels = reader.ReadBytes(width * height * 4);
    return new RgbaImage(width, height, pixels);
  }

  public void SavePng(RgbaImage image, string path)
  {
    using FileStream stream = File.Create(path);
    using BinaryWriter writer = new(stream, Encoding.UTF8, leaveOpen: false);
    writer.Write(image.Width);
    writer.Write(image.Height);
    writer.Write(image.PixelData);
  }
}
