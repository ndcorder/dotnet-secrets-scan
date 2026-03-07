using SecretsScan.Models;

namespace SecretsScan.Detection;

/// <summary>
/// Detects potential secrets by computing Shannon entropy of configuration values.
/// High-entropy strings that don't match known safe patterns are flagged.
/// </summary>
public sealed class EntropyDetector : ISecretDetector
{
    private const double EntropyThreshold = 4.5;
    private const string PatternName = "High Entropy String";

    /// <inheritdoc />
    public IEnumerable<Finding> Detect(string configKey, string value, string sourceFile)
    {
        if (string.IsNullOrEmpty(value))
        {
            yield break;
        }

        // Skip short values
        if (value.Length <= 16)
        {
            yield break;
        }

        // Skip values containing spaces
        if (value.Contains(' '))
        {
            yield break;
        }

        // Skip URLs
        if (value.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
            value.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            yield break;
        }

        // Skip file paths (Unix-style starting with / or Windows-style containing :\)
        if (value.StartsWith('/') || value.Contains(@":\"))
        {
            yield break;
        }

        // Skip placeholders
        if (PlaceholderDetector.IsPlaceholder(value))
        {
            yield break;
        }

        var entropy = CalculateShannonEntropy(value);

        if (entropy > EntropyThreshold)
        {
            yield return new Finding
            {
                ConfigKey = configKey,
                Value = Finding.MaskValue(value),
                SourceFile = sourceFile,
                PatternName = PatternName,
                Severity = Severity.Info,
                Description =
                    $"Value has high Shannon entropy ({entropy:F2} bits), which may indicate a secret.",
                Hash = Finding.ComputeHash(sourceFile, configKey, PatternName)
            };
        }
    }

    /// <summary>
    /// Calculates the Shannon entropy of a string.
    /// Shannon entropy = -sum(p * log2(p)) where p is the frequency of each character.
    /// </summary>
    public static double CalculateShannonEntropy(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return 0.0;
        }

        // Count character frequencies
        var frequencies = new Dictionary<char, int>();
        foreach (var c in input)
        {
            frequencies.TryGetValue(c, out var count);
            frequencies[c] = count + 1;
        }

        var length = (double)input.Length;
        var entropy = 0.0;

        foreach (var count in frequencies.Values)
        {
            var p = count / length;
            if (p > 0)
            {
                entropy -= p * Math.Log2(p);
            }
        }

        return entropy;
    }

}
