namespace StegCrypt.Imaging;

/// <summary>Creates image adapters by name or from the process environment.</summary>
public static class ImageAdapterFactory
{
  /// <summary>Environment variable used to select the default image backend.</summary>
  public const string BackendEnvironmentVariable = "STEGCRYPT_IMAGE_BACKEND";

  /// <summary>Gets the default backend name.</summary>
  public const string DefaultBackend = "skia";

  /// <summary>
  /// Creates an image adapter.
  /// When <paramref name="backend"/> is null, the environment variable is read;
  /// if it is unset or empty, SkiaSharp is selected.
  /// </summary>
  /// <param name="backend">Either <c>skia</c>/<c>skiasharp</c> or <c>imagesharp</c>.</param>
  public static IImageAdapter Create(string? backend = null)
  {
    string? selected = string.IsNullOrWhiteSpace(backend)
        ? Environment.GetEnvironmentVariable(BackendEnvironmentVariable)
        : backend;

    if (string.IsNullOrWhiteSpace(selected))
    {
      selected = DefaultBackend;
    }

    return selected.Trim().ToLowerInvariant() switch
    {
      "skia" or "skiasharp" => new SkiaSharpImageAdapter(),
#if IMAGESHARP
            "image" or "imagesharp" => new ImageSharpImageAdapter(),
#else
      "image" or "imagesharp" => throw new ArgumentException(
          "The ImageSharp backend is not included in this build. " +
          "Rebuild with -p:EnableImageSharp=true (requires a Six Labors license for Release).",
          nameof(backend)),
#endif
      _ => throw new ArgumentException(
          $"Unknown image backend '{selected}'. Use 'skia' or 'imagesharp'.",
          nameof(backend))
    };
  }
}
