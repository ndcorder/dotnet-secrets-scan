using System.Text.RegularExpressions;

namespace SecretsScan.Detection;

/// <summary>
/// Identifies values that are placeholders, templates, or non-secret defaults
/// and should not be flagged as secrets.
/// </summary>
public static partial class PlaceholderDetector
{
    private static readonly string[] PlaceholderTokens =
    [
        "CHANGE_ME",
        "YOUR-",
        "TODO",
        "PLACEHOLDER",
        "XXX",
        "EXAMPLE"
    ];

    /// <summary>
    /// Returns true if the value is a known placeholder, template variable,
    /// Key Vault reference, or non-secret default value.
    /// </summary>
    public static bool IsPlaceholder(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return true;
        }

        // Environment variable patterns: ${...} or %...%
        if (EnvVarDollarRegex().IsMatch(value) || EnvVarPercentRegex().IsMatch(value))
        {
            return true;
        }

        // Azure Key Vault reference
        if (value.Contains("@Microsoft.KeyVault(", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // Common placeholder tokens (case-insensitive)
        foreach (var token in PlaceholderTokens)
        {
            if (value.Contains(token, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        // Localhost / loopback / localdb
        if (value.Equals("localhost", StringComparison.OrdinalIgnoreCase)
            || value == "127.0.0.1"
            || value.Contains("(localdb)", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    [GeneratedRegex(@"\$\{.+\}")]
    private static partial Regex EnvVarDollarRegex();

    [GeneratedRegex(@"%.+%")]
    private static partial Regex EnvVarPercentRegex();
}
