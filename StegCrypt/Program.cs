using System.CommandLine;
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
    // Preserve the historical behavior: bare invocation launches the TUI.
    if (args.Length == 0)
    {
      TerminalUi.Run();
      return 0;
    }

    try
    {
      // Subcommand names are case-insensitive, matching the previous dispatcher.
      // Option names remain case-sensitive, as they were before.
      if (args.Length > 0 && args[0].Length > 0 && args[0][0] is not ('-' or '@'))
      {
        args[0] = args[0].ToLowerInvariant();
      }

      RootCommand root = BuildRootCommand();
      ParseResult result = root.Parse(args);

      // Usage errors exit with code 2; the library's default parse-error
      // middleware would return 1, so they are reported here instead.
      if (result.Errors.Count > 0 || result.UnmatchedTokens.Count > 0)
      {
        return ReportParseErrors(root, result);
      }

      return result.Invoke();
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

  private static RootCommand BuildRootCommand()
  {
    RootCommand root = new("StegCrypt - encrypted image steganography");
    root.Description =
      "Hides encrypted UTF-8 messages in images using RGB least-significant-bit steganography.";

    Command ui = new("ui", "Launch the interactive terminal interface.");
    ui.SetAction(_ => InvokeSafely(() =>
    {
      TerminalUi.Run();
      return 0;
    }));
    root.Add(ui);

    Command encode = new("encode", "Embed an encrypted message into a PNG image.");
    Argument<string> coverImage = new("cover-image")
    {
      Description = "Path to the source image."
    };
    Argument<string> outputImage = new("output-png")
    {
      Description = "Destination PNG path."
    };
    Option<string?> messageOption = new("--message", "-m")
    {
      Description = "Message text to embed."
    };
    Option<string?> messageFileOption = new("--message-file")
    {
      Description = "Path to a UTF-8 file containing the message."
    };
    Option<string?> encodeBackend = BackendOption("--backend");

    encode.Add(coverImage);
    encode.Add(outputImage);
    encode.Add(messageOption);
    encode.Add(messageFileOption);
    encode.Add(encodeBackend);
    encode.SetAction(result => InvokeSafely(() => Encode(
      result, coverImage, outputImage, messageOption, messageFileOption, encodeBackend)));
    root.Add(encode);

    Command decode = new("decode", "Extract and decrypt a message from a PNG image.");
    Argument<string> stegoImage = new("stego-image")
    {
      Description = "Path to the image containing the payload."
    };
    Option<string?> decodeOutput = new("--output", "-o")
    {
      Description = "Write the decoded message to this file instead of the console."
    };
    Option<string?> decodeBackend = BackendOption("--backend");

    decode.Add(stegoImage);
    decode.Add(decodeOutput);
    decode.Add(decodeBackend);
    decode.SetAction(result => InvokeSafely(() => Decode(result, stegoImage, decodeOutput, decodeBackend)));
    root.Add(decode);

    Command help = new("help", "Show command-line usage.");
    help.SetAction(_ => InvokeSafely(() => root.Parse("--help").Invoke()));
    root.Add(help);

    return root;
  }

  // ParseResult.Invoke() runs a default exception-handler middleware that would
  // swallow action exceptions and return 1, bypassing Main's catch blocks.
  // Wrapping each action preserves the documented exit codes instead.
  private static int InvokeSafely(Func<int> action)
  {
    try
    {
      return action();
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

  private static int ReportParseErrors(RootCommand root, ParseResult result)
  {
    foreach (System.CommandLine.Parsing.ParseError error in result.Errors)
    {
      Console.Error.WriteLine(error.Message);
    }

    // When unmatched tokens are treated as errors (the default), each one
    // already produced a ParseError above; only report them separately when
    // no errors were recorded, to avoid printing every problem twice.
    if (result.Errors.Count == 0)
    {
      foreach (string token in result.UnmatchedTokens)
      {
        Console.Error.WriteLine($"Unrecognized argument or option '{token}'.");
      }
    }

    // Show the help of the innermost command that was recognized.
    string commandName = result.CommandResult?.Command.Name ?? root.Name;
    string[] helpArgs = commandName == root.Name
      ? ["--help"]
      : [commandName, "--help"];
    root.Parse(helpArgs).Invoke();

    return 2;
  }

  private static Option<string?> BackendOption(string name) => new(name)
  {
    Description =
      "Image backend: skia (default) or imagesharp. " +
      "Overrides the STEGCRYPT_IMAGE_BACKEND environment variable."
  };

  private static int Encode(
    ParseResult result,
    Argument<string> coverImage,
    Argument<string> outputImage,
    Option<string?> messageOption,
    Option<string?> messageFileOption,
    Option<string?> backendOption)
  {
    string coverPath = result.GetRequiredValue(coverImage);
    string outputPath = result.GetRequiredValue(outputImage);
    string? message = result.GetValue(messageOption);
    string? messageFile = result.GetValue(messageFileOption);

    if (message is not null && messageFile is not null)
    {
      Console.Error.WriteLine("Error: --message and --message-file cannot be used together.");
      return 2;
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
      ThrowHelper.ThrowArgumentException("The message cannot be empty.");
    }

    string password = PasswordPrompt.ReadPassword("Encryption password: ");
    if (string.IsNullOrEmpty(password))
    {
      ThrowHelper.ThrowArgumentException("The password cannot be empty.");
    }

    IImageAdapter adapter = ImageAdapterFactory.Create(result.GetValue(backendOption));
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

  private static int Decode(
    ParseResult result,
    Argument<string> stegoImage,
    Option<string?> outputOption,
    Option<string?> backendOption)
  {
    string stegoPath = result.GetRequiredValue(stegoImage);
    string password = PasswordPrompt.ReadPassword("Decryption password: ");
    if (string.IsNullOrEmpty(password))
    {
      ThrowHelper.ThrowArgumentException("The password cannot be empty.");
    }

    IImageAdapter adapter = ImageAdapterFactory.Create(result.GetValue(backendOption));
    SteganographyService steganography = new(adapter);

    using EncryptedMessage encrypted = steganography.Extract(stegoPath);
    string message = Crypto.Decrypt(encrypted, password);

    string? outputPath = result.GetValue(outputOption);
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
}
