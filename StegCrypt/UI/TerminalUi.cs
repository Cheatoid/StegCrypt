using System.Text;
using StegCrypt.Imaging;
using StegCrypt.Security;
using Terminal.Gui.App;
using Terminal.Gui.ViewBase;
using Terminal.Gui.Views;

namespace StegCrypt.UI;

/// <summary>Terminal.Gui v2 interactive interface for encoding and decoding.</summary>
internal static class TerminalUi
{
  /// <summary>Runs the terminal user interface.</summary>
  public static void Run()
  {
    CryptoService crypto = new();
    SteganographyService steganography = new();

    using IApplication app = Application.Create().Init();
    using Window window = new()
    {
      Title = "StegCrypt  |  AES-256-CBC + HMAC-SHA256  |  RGB LSB",
      Width = Dim.Fill(),
      Height = Dim.Fill()
    };

    Tabs tabs = new()
    {
      X = 1,
      Y = 1,
      Width = Dim.Fill(2),
      Height = Dim.Fill(1)
    };

    View encodeTab = new()
    {
      Title = "Encode",
      Width = Dim.Fill(),
      Height = Dim.Fill()
    };

    Label coverLabel = new() { Text = "Cover image:", X = 1, Y = 1 };
    TextField coverField = new() { X = 20, Y = 1, Width = Dim.Fill(1) };
    Label outputPngLabel = new() { Text = "Output PNG:", X = 1, Y = 3 };
    TextField outputPngField = new() { X = 20, Y = 3, Width = Dim.Fill(1) };
    Label messageFileLabel = new() { Text = "Message file:", X = 1, Y = 5 };
    TextField messageFileField = new() { X = 20, Y = 5, Width = Dim.Fill(1) };
    Label encodePasswordLabel = new() { Text = "Password:", X = 1, Y = 7 };
    TextField encodePasswordField = new()
    {
      X = 20,
      Y = 7,
      Width = Dim.Fill(1),
      Secret = true
    };
    Button encodeButton = new() { Text = "Encode message", X = 20, Y = 8, Width = 22 };

    encodeTab.Add(
        coverLabel,
        coverField,
        outputPngLabel,
        outputPngField,
        messageFileLabel,
        messageFileField,
        encodePasswordLabel,
        encodePasswordField,
        encodeButton);

    View decodeTab = new()
    {
      Title = "Decode",
      Width = Dim.Fill(),
      Height = Dim.Fill()
    };

    Label stegoImageLabel = new() { Text = "Stego image:", X = 1, Y = 1 };
    TextField stegoImageField = new() { X = 20, Y = 1, Width = Dim.Fill(1) };
    Label decodedFileLabel = new() { Text = "Save message to:", X = 1, Y = 3 };
    TextField decodedFileField = new() { X = 20, Y = 3, Width = Dim.Fill(1) };
    Label decodePasswordLabel = new() { Text = "Password:", X = 1, Y = 5 };
    TextField decodePasswordField = new()
    {
      X = 20,
      Y = 5,
      Width = Dim.Fill(1),
      Secret = true
    };
    Button decodeButton = new() { Text = "Decode message", X = 20, Y = 6, Width = 22 };

    decodeTab.Add(
        stegoImageLabel,
        stegoImageField,
        decodedFileLabel,
        decodedFileField,
        decodePasswordLabel,
        decodePasswordField,
        decodeButton);

    tabs.Add(encodeTab);
    tabs.Add(decodeTab);

    Label statusLabel = new()
    {
      Text = $"Ready. Image backend: {steganography.BackendName}. Press Esc to exit.",
      X = 2,
      Y = Pos.AnchorEnd(),
      Width = Dim.Fill(2)
    };

    encodeButton.Accepted += async (_, _) =>
    {
      string coverPath = coverField.Text;
      string outputPath = outputPngField.Text;
      string messagePath = messageFileField.Text;
      string password = encodePasswordField.Text;

      if (string.IsNullOrWhiteSpace(coverPath) ||
              string.IsNullOrWhiteSpace(outputPath) ||
              string.IsNullOrWhiteSpace(messagePath) ||
              string.IsNullOrEmpty(password))
      {
        statusLabel.Text = "Provide cover image, output PNG, message file, and password.";
        return;
      }

      encodeButton.Enabled = false;
      statusLabel.Text = "Encoding...";

      try
      {
        await Task.Run(() =>
            {
              string message = File.ReadAllText(
                      messagePath,
                      new UTF8Encoding(false, true));

              using EncryptedMessage encrypted = crypto.Encrypt(message, password);
              steganography.Embed(coverPath, outputPath, encrypted);

              // Ensure correctness: the written PNG must decode back to the exact input message.
              RoundTripVerifier.Verify(steganography, crypto, outputPath, message, password);
            });

        statusLabel.Text = $"Encoded and verified successfully: {Path.GetFullPath(outputPath)}";
        encodePasswordField.Text = string.Empty;
      }
      catch (Exception ex)
      {
        statusLabel.Text = $"Encode failed: {ex.Message}";
      }
      finally
      {
        encodeButton.Enabled = true;
      }
    };

    decodeButton.Accepted += async (_, _) =>
    {
      string imagePath = stegoImageField.Text;
      string outputPath = decodedFileField.Text;
      string password = decodePasswordField.Text;

      if (string.IsNullOrWhiteSpace(imagePath) ||
              string.IsNullOrWhiteSpace(outputPath) ||
              string.IsNullOrEmpty(password))
      {
        statusLabel.Text = "Provide stego image, output text file, and password.";
        return;
      }

      decodeButton.Enabled = false;
      statusLabel.Text = "Extracting and decrypting...";

      try
      {
        string decoded = await Task.Run(() =>
            {
              using EncryptedMessage encrypted = steganography.Extract(imagePath);
              return crypto.Decrypt(encrypted, password);
            });

        await File.WriteAllTextAsync(
                outputPath,
                decoded,
                new UTF8Encoding(false, true));

        statusLabel.Text = $"Decoded successfully: {Path.GetFullPath(outputPath)}";
        decodePasswordField.Text = string.Empty;
      }
      catch (Exception ex)
      {
        statusLabel.Text = $"Decode failed: {ex.Message}";
      }
      finally
      {
        decodeButton.Enabled = true;
      }
    };

    window.Add(tabs, statusLabel);

    app.Run(window);
  }
}
