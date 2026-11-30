using System.Security.Cryptography;
using System.Text;
using StegCrypt.Imaging;
using StegCrypt.Security;
using StegCrypt.UI;

namespace StegCrypt;

/// <summary>StegCrypt command-line and Terminal.Gui application entry point.</summary>
internal static class Program
{
  private static readonly CryptoService Crypto = new();

  /// <summary>Application entry point.</summary>
  public static int Main(string[] args)
  {
    try
    {
      if (args.Length == 0 || IsCommand(args[0], "ui"))
      {
        TerminalUi.Run();
        return 0;
      }

      if (IsCommand(args[0], "help") || args[0] is "--help" or "-h")
      {
        PrintHelp();
        return 0;
      }

      if (IsCommand(args[0], "encode"))
      {
        return Encode(args);
      }

      if (IsCommand(args[0], "decode"))
      {
        return Decode(args);
      }

      PrintHelp();
      return 2;
    }
    catch (CryptographicException ex)
    {
      Console.Error.WriteLine($"Authentication/decryption failed: {ex.Message}");
      return 3;
    }
    catch (InvalidDataException ex)
    {
      Console.Error.WriteLine($"Invalid or corrupted data: {ex.Message}");
      return 3;
    }
    catch (Exception ex)
    {
      Console.Error.WriteLine($"Error: {ex.Message}");
      return 1;
    }
  }

  private static int Encode(string[] args)
  {
    if (args.Length < 3)
    {
      PrintHelp();
      return 2;
    }

    string coverPath = args[1];
    string outputPath = args[2];
    string? message = null;
    string? messageFile = null;
    string? backend = null;

    for (int index = 3; index < args.Length; index++)
    {
      switch (args[index])
      {
        case "--message" when message is null && messageFile is null && index + 1 < args.Length:
          message = args[++index];
          break;

        case "--message-file" when message is null && messageFile is null && index + 1 < args.Length:
          messageFile = args[++index];
          break;

        case "--backend" when backend is null && index + 1 < args.Length:
          backend = args[++index];
          break;

        default:
          PrintHelp();
          return 2;
      }
    }

    if (messageFile is not null)
    {
      message = File.ReadAllText(messageFile, new UTF8Encoding(false, true));
    }
    else if (message is null)
    {
      Console.Write("Message: ");
      message = Console.ReadLine();
    }

    if (string.IsNullOrEmpty(message))
    {
      throw new ArgumentException("The message cannot be empty.");
    }

    string password = PasswordPrompt.ReadPassword("Encryption password: ");
    if (string.IsNullOrEmpty(password))
    {
      throw new ArgumentException("The password cannot be empty.");
    }

    IImageAdapter adapter = ImageAdapterFactory.Create(backend);
    SteganographyService steganography = new(adapter);

    using EncryptedMessage encrypted = Crypto.Encrypt(message, password);
    steganography.Embed(coverPath, outputPath, encrypted);

    // Ensure correctness: the written PNG must decode back to the exact input message.
    RoundTripVerifier.Verify(steganography, Crypto, outputPath, message, password);

    Console.WriteLine("Message successfully embedded.");
    Console.WriteLine("Round-trip verified: the output decodes to the original message.");
    Console.WriteLine($"Image backend: {steganography.BackendName}");
    Console.WriteLine($"Output PNG: {Path.GetFullPath(outputPath)}");
    return 0;
  }

  private static int Decode(string[] args)
  {
    if (args.Length < 2)
    {
      PrintHelp();
      return 2;
    }

    string? outputPath = null;
    string? backend = null;

    for (int index = 2; index < args.Length; index++)
    {
      switch (args[index])
      {
        case "--output" when outputPath is null && index + 1 < args.Length:
          outputPath = args[++index];
          break;

        case "--backend" when backend is null && index + 1 < args.Length:
          backend = args[++index];
          break;

        default:
          PrintHelp();
          return 2;
      }
    }

    string password = PasswordPrompt.ReadPassword("Decryption password: ");
    if (string.IsNullOrEmpty(password))
    {
      throw new ArgumentException("The password cannot be empty.");
    }

    IImageAdapter adapter = ImageAdapterFactory.Create(backend);
    SteganographyService steganography = new(adapter);

    using EncryptedMessage encrypted = steganography.Extract(args[1]);
    string message = Crypto.Decrypt(encrypted, password);

    if (outputPath is not null)
    {
      File.WriteAllText(outputPath, message, new UTF8Encoding(false, true));
      Console.WriteLine($"Message successfully decoded to: {Path.GetFullPath(outputPath)}");
    }
    else
    {
      Console.WriteLine();
      Console.WriteLine("Decoded message:");
      Console.WriteLine(new string('-', 60));
      Console.WriteLine(message);
      Console.WriteLine(new string('-', 60));
    }

    Console.WriteLine($"Image backend: {steganography.BackendName}");
    return 0;
  }

  private static bool IsCommand(string value, string expected) =>
      string.Equals(value, expected, StringComparison.OrdinalIgnoreCase);

  private static void PrintHelp()
  {
    Console.WriteLine(
        """
            StegCrypt - encrypted image steganography

            Usage:
              stegcrypt [ui]
              stegcrypt encode <cover-image> <output.png>
                  [--message <text> | --message-file <file>]
                  [--backend skia|imagesharp]
              stegcrypt decode <stego-image>
                  [--output <message-file>]
                  [--backend skia|imagesharp]

            Examples:
              stegcrypt encode photograph.png hidden.png --message "Hello from StegCrypt"
              stegcrypt encode photograph.png hidden.png --message-file message.txt --backend imagesharp
              stegcrypt decode hidden.png
              stegcrypt decode hidden.png --output recovered.txt --backend skia

            Image backend:
              SkiaSharp is the default. Use --backend imagesharp to select ImageSharp.
              Set STEGCRYPT_IMAGE_BACKEND=imagesharp to change the default for the UI
              and for commands that do not specify --backend.

            Passwords are entered interactively and are not accepted as command-line arguments.
            Output is always PNG; JPEG recompression, resizing, or cropping can destroy the payload.
            """);
  }
}
