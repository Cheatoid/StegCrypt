namespace StegCrypt.Imaging;

/// <summary>
/// Adapts an image library to StegCrypt's canonical RGBA8 image representation.
/// Implementations must preserve RGB channel values exactly when writing PNG.
/// </summary>
public interface IImageAdapter
{
  /// <summary>Gets the adapter's stable display name.</summary>
  string Name { get; }

  /// <summary>Loads an image and converts it to tightly packed, unpremultiplied RGBA8.</summary>
  RgbaImage Load(string path);

  /// <summary>Writes the supplied RGBA8 pixels to a lossless PNG file.</summary>
  void SavePng(RgbaImage image, string path);
}
