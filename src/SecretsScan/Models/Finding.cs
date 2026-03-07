using System.Security.Cryptography;
using System.Text;

namespace SecretsScan.Models;

/// <summary>
/// Represents a detected secret finding.
/// </summary>
public sealed record Finding
{
    public required string ConfigKey { get; init; }

    /// <summary>
    /// The detected value, masked to avoid exposing the full secret.
    /// </summary>
    public required string Value { get; init; }

    public required string SourceFile { get; init; }

    public required string PatternName { get; init; }

    public required Severity Severity { get; init; }

    public required string Description { get; init; }

    /// <summary>
    /// SHA-256 hash of "{sourceFile}:{configKey}:{patternName}" used
    /// for baseline comparison and deduplication.
    /// </summary>
    public required string Hash { get; init; }

    /// <summary>
    /// Computes a deterministic SHA-256 hash for a finding based on
    /// source file, config key, and pattern name.
    /// </summary>
    public static string ComputeHash(string sourceFile, string configKey, string patternName)
    {
        var input = $"{sourceFile}:{configKey}:{patternName}";
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(input));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    /// <summary>
    /// Masks a value by showing only the first 4 characters followed by "***".
    /// Values shorter than 4 characters are fully masked.
    /// </summary>
    public static string MaskValue(string value)
    {
        if (value.Length <= 4)
        {
            return "***";
        }

        return string.Concat(value.AsSpan(0, 4), "***");
    }
}
