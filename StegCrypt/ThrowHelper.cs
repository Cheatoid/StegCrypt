using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace StegCrypt;

/// <summary>
/// Exception factories and throw helpers for cold error paths. Each method is marked
/// <see cref="MethodImplOptions.NoInlining"/> so exception construction stays out of
/// the caller's IL: guard call sites become a single <c>ThrowHelper.ThrowX(...)</c>
/// the JIT can fold into a cheap branch, keeping hot paths small and inlinable.
/// The exception-returning factories remain for throw expressions where a value is
/// required (e.g. catch blocks whose reachability the compiler must see).
/// </summary>
internal static class ThrowHelper
{
  [MethodImpl(MethodImplOptions.NoInlining)]
  public static ArgumentException ArgumentException(string message, string? paramName = null) =>
    new(message, paramName);

  [MethodImpl(MethodImplOptions.NoInlining)]
  public static ArgumentOutOfRangeException ArgumentOutOfRange(string? paramName = null) =>
    new(paramName);

  [MethodImpl(MethodImplOptions.NoInlining)]
  public static FileNotFoundException FileNotFound(string message, string? fileName = null) =>
    new(message, fileName);

  [MethodImpl(MethodImplOptions.NoInlining)]
  public static DirectoryNotFoundException DirectoryNotFound(string message) =>
    new(message);

  [MethodImpl(MethodImplOptions.NoInlining)]
  public static InvalidDataException InvalidData(string message) =>
    new(message);

  [MethodImpl(MethodImplOptions.NoInlining)]
  public static InvalidDataException InvalidData(string message, Exception innerException) =>
    new(message, innerException);

  [MethodImpl(MethodImplOptions.NoInlining)]
  public static InvalidOperationException InvalidOperation(string message) =>
    new(message);

  [MethodImpl(MethodImplOptions.NoInlining)]
  public static CryptographicException Cryptographic(string message) =>
    new(message);

  [MethodImpl(MethodImplOptions.NoInlining)]
  public static IOException IO(string message) =>
    new(message);

  [DoesNotReturn, MethodImpl(MethodImplOptions.NoInlining)]
  public static void ThrowArgumentException(string message, string? paramName = null) =>
    throw ArgumentException(message, paramName);

  [DoesNotReturn, MethodImpl(MethodImplOptions.NoInlining)]
  public static void ThrowArgumentOutOfRange(string? paramName = null) =>
    throw ArgumentOutOfRange(paramName);

  [DoesNotReturn, MethodImpl(MethodImplOptions.NoInlining)]
  public static void ThrowFileNotFound(string message, string? fileName = null) =>
    throw FileNotFound(message, fileName);

  [DoesNotReturn, MethodImpl(MethodImplOptions.NoInlining)]
  public static void ThrowDirectoryNotFound(string message) =>
    throw DirectoryNotFound(message);

  [DoesNotReturn, MethodImpl(MethodImplOptions.NoInlining)]
  public static void ThrowInvalidData(string message) =>
    throw InvalidData(message);

  [DoesNotReturn, MethodImpl(MethodImplOptions.NoInlining)]
  public static void ThrowInvalidData(string message, Exception innerException) =>
    throw InvalidData(message, innerException);

  [DoesNotReturn, MethodImpl(MethodImplOptions.NoInlining)]
  public static void ThrowInvalidOperation(string message) =>
    throw InvalidOperation(message);

  [DoesNotReturn, MethodImpl(MethodImplOptions.NoInlining)]
  public static void ThrowCryptographic(string message) =>
    throw Cryptographic(message);

  [DoesNotReturn, MethodImpl(MethodImplOptions.NoInlining)]
  public static void ThrowIO(string message) =>
    throw IO(message);
}
