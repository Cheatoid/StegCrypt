using StegCrypt.Imaging;

namespace StegCrypt.Tests;

public class ImageAdapterFactoryTests
{
  [Theory]
  [InlineData("skia")]
  [InlineData("SKIA")]
  [InlineData("skiasharp")]
  [InlineData("  Skia  ")]
  public void Create_SkiaAliases_ReturnSkiaSharpAdapter(string backend)
  {
    IImageAdapter adapter = ImageAdapterFactory.Create(backend);

    Assert.IsType<SkiaSharpImageAdapter>(adapter);
  }

  [Fact]
  public void Create_NullBackend_DefaultsToSkia()
  {
    // Only valid when STEGCRYPT_IMAGE_BACKEND is unset in the environment.
    string? env = Environment.GetEnvironmentVariable(
      ImageAdapterFactory.BackendEnvironmentVariable);

    if (string.IsNullOrWhiteSpace(env))
    {
      Assert.IsType<SkiaSharpImageAdapter>(ImageAdapterFactory.Create(null));
    }
  }

  [Theory]
  [InlineData("bogus")]
  [InlineData("png")]
  [InlineData("skia2")]
  public void Create_UnknownBackend_Throws(string backend)
  {
    Assert.Throws<ArgumentException>(() => ImageAdapterFactory.Create(backend));
  }

  [Fact]
  public void Create_ImageSharp_WhenBackendNotCompiled_Throws()
  {
    // StegCrypt.Tests builds StegCrypt without EnableImageSharp, so the IMAGESHARP
    // symbol is undefined and the backend is guarded out.
    Assert.Throws<ArgumentException>(() => ImageAdapterFactory.Create("imagesharp"));
  }

  [Fact]
  public void Create_EnvironmentVariable_OverridesDefault()
  {
    const string variable = ImageAdapterFactory.BackendEnvironmentVariable;
    string? previous = Environment.GetEnvironmentVariable(variable);

    try
    {
      Environment.SetEnvironmentVariable(variable, "imagesharp");
      // imagesharp is not compiled in, so the env override must surface the same error.
      Assert.Throws<ArgumentException>(() => ImageAdapterFactory.Create(null));
    }
    finally
    {
      Environment.SetEnvironmentVariable(variable, previous);
    }
  }
}
