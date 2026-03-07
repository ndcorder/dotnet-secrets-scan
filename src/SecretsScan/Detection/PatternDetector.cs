using System.Text.RegularExpressions;
using SecretsScan.Models;

namespace SecretsScan.Detection;

/// <summary>
/// Detects secrets by matching configuration keys and values against
/// a built-in set of regex patterns for known secret formats.
/// </summary>
public sealed class PatternDetector : ISecretDetector
{
    private static readonly List<SecretPattern> Patterns;

    static PatternDetector()
    {
        Patterns =
        [
        new SecretPattern
        {
            Name = "Azure AD Client Secret",
            KeyPattern = @"(?i)ClientSecret",
            ValuePattern = null,
            Severity = Severity.Critical,
            Description = "Azure AD / Entra ID client secret detected in configuration."
        },
        new SecretPattern
        {
            Name = "AWS Access Key",
            KeyPattern = null,
            ValuePattern = @"AKIA[0-9A-Z]{16}",
            Severity = Severity.Critical,
            Description = "AWS access key ID detected in configuration value."
        },
        new SecretPattern
        {
            Name = "JWT Signing Key",
            KeyPattern = @"(?i)(Jwt|Token).*(Key|Secret)",
            ValuePattern = null,
            Severity = Severity.Error,
            Description = "JWT or token signing key/secret detected in configuration."
        },
        new SecretPattern
        {
            Name = "SendGrid Key",
            KeyPattern = null,
            ValuePattern = @"SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}",
            Severity = Severity.Critical,
            Description = "SendGrid API key detected in configuration value."
        },
        new SecretPattern
        {
            Name = "Stripe Secret Key",
            KeyPattern = null,
            ValuePattern = @"sk_live_[a-zA-Z0-9]{24,}",
            Severity = Severity.Critical,
            Description = "Stripe live secret key detected in configuration value."
        },
        new SecretPattern
        {
            Name = "Generic Secret Key",
            KeyPattern = @"(?i)(ApiKey|Secret|Password)",
            ValuePattern = null,
            Severity = Severity.Warning,
            Description = "Configuration key suggests a secret or credential."
        }
        ];

        foreach (var pattern in Patterns)
        {
            pattern.Validate();
        }
    }

    /// <summary>
    /// Returns all registered secret patterns.
    /// </summary>
    public static IReadOnlyList<SecretPattern> GetPatterns() => Patterns.AsReadOnly();

    private static readonly TimeSpan RegexTimeout = TimeSpan.FromSeconds(1);

    /// <inheritdoc />
    public IEnumerable<Finding> Detect(string configKey, string value, string sourceFile)
    {
        foreach (var pattern in Patterns)
        {
            Finding? finding = null;

            if (pattern.KeyPattern is not null)
            {
                // Key-match pattern: key must match AND value must not be a placeholder
                try
                {
                    if (Regex.IsMatch(configKey, pattern.KeyPattern, RegexOptions.None, RegexTimeout) &&
                        !PlaceholderDetector.IsPlaceholder(value))
                    {
                        finding = CreateFinding(configKey, value, sourceFile, pattern);
                    }
                }
                catch (RegexMatchTimeoutException)
                {
                    // Pattern timed out — skip silently.
                }
            }
            else if (pattern.ValuePattern is not null)
            {
                // Value-match pattern: value must match the regex
                try
                {
                    if (Regex.IsMatch(value, pattern.ValuePattern, RegexOptions.None, RegexTimeout))
                    {
                        finding = CreateFinding(configKey, value, sourceFile, pattern);
                    }
                }
                catch (RegexMatchTimeoutException)
                {
                    // Pattern timed out — skip silently.
                }
            }

            if (finding is not null)
            {
                yield return finding;
            }
        }
    }

    private static Finding CreateFinding(
        string configKey, string value, string sourceFile, SecretPattern pattern)
    {
        return new Finding
        {
            ConfigKey = configKey,
            Value = Finding.MaskValue(value),
            SourceFile = sourceFile,
            PatternName = pattern.Name,
            Severity = pattern.Severity,
            Description = pattern.Description,
            Hash = Finding.ComputeHash(sourceFile, configKey, pattern.Name)
        };
    }

}
