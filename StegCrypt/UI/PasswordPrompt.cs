using System.Text;

namespace StegCrypt.UI;

/// <summary>Reads a password without echoing its characters to the console.</summary>
internal static class PasswordPrompt
{
  /// <summary>Prompts for a password, masking interactive input with asterisks.</summary>
  public static string ReadPassword(string prompt)
  {
    Console.Write(prompt);

    if (Console.IsInputRedirected)
    {
      return Console.ReadLine() ?? string.Empty;
    }

    StringBuilder password = new();
    while (true)
    {
      ConsoleKeyInfo key = Console.ReadKey(intercept: true);

      if (key.Key == ConsoleKey.Enter)
      {
        Console.WriteLine();
        return password.ToString();
      }

      if (key.Key == ConsoleKey.Backspace)
      {
        if (password.Length > 0)
        {
          password.Length--;
          Console.Write("\b \b");
        }

        continue;
      }

      if (!char.IsControl(key.KeyChar))
      {
        password.Append(key.KeyChar);
        Console.Write('*');
      }
    }
  }
}
