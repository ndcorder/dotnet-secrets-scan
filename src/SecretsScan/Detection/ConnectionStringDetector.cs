using SecretsScan.Models;

namespace SecretsScan.Detection;

/// <summary>
/// Detects secrets embedded in connection string values by parsing
/// Key=Value pairs and inspecting password/account key segments.
/// </summary>
public sealed class ConnectionStringDetector : ISecretDetector
{
    private static readonly List<SecretPattern> Patterns;

    static ConnectionStringDetector()
    {
        Patterns =
        [
        new SecretPattern
        {
            Name = "Connection String Password",
            KeyPattern = @"(?i)(Password|Pwd)",
            ValuePattern = null,
            Severity = Severity.Critical,
            Description = "Password detected in connection string."
        },
        new SecretPattern
        {
            Name = "Azure Storage Account Key",
            KeyPattern = @"(?i)AccountKey",
            ValuePattern = null,
            Severity = Severity.Critical,
            Description = "Azure Storage account key detected in connection string."
        }
        ];

        foreach (var pattern in Patterns)
        {
            pattern.Validate();
        }
    }

    /// <summary>
    /// Returns all registered connection string patterns.
    /// </summary>
    public static IReadOnlyList<SecretPattern> GetPatterns() => Patterns.AsReadOnly();

    /// <inheritdoc />
    public IEnumerable<Finding> Detect(string configKey, string value, string sourceFile)
    {
        // Only process values that look like connection strings (contain at least one ';' and '=')
        if (!value.Contains('=') || !value.Contains(';'))
        {
            yield break;
        }

        var segments = ParseConnectionString(value);

        // Skip if integrated/trusted authentication is used
        if (HasIntegratedSecurity(segments))
        {
            yield break;
        }

        // Check for Password / Pwd
        foreach (var (key, segmentValue) in segments)
        {
            if (IsPasswordKey(key) && !PlaceholderDetector.IsPlaceholder(segmentValue))
            {
                yield return CreateFinding(
                    configKey,
                    segmentValue,
                    sourceFile,
                    "Connection String Password",
                    "Password detected in connection string.",
                    Severity.Critical);
            }
            else if (IsAccountKey(key) && !PlaceholderDetector.IsPlaceholder(segmentValue))
            {
                yield return CreateFinding(
                    configKey,
                    segmentValue,
                    sourceFile,
                    "Azure Storage Account Key",
                    "Azure Storage account key detected in connection string.",
                    Severity.Critical);
            }
        }
    }

    private static List<KeyValuePair<string, string>> ParseConnectionString(string connectionString)
    {
        var result = new List<KeyValuePair<string, string>>();

        // Split on ';' but respect quoted values (single and double quotes)
        var segments = SplitRespectingQuotes(connectionString);
        foreach (var part in segments)
        {
            var trimmed = part.Trim();
            if (trimmed.Length == 0)
            {
                continue;
            }

            var eqIndex = trimmed.IndexOf('=');
            if (eqIndex <= 0)
            {
                continue;
            }

            var key = trimmed[..eqIndex].Trim();
            var val = trimmed[(eqIndex + 1)..].Trim();
            result.Add(new KeyValuePair<string, string>(key, val));
        }

        return result;
    }

    private static List<string> SplitRespectingQuotes(string input)
    {
        var segments = new List<string>();
        var current = new System.Text.StringBuilder();
        var inSingleQuote = false;
        var inDoubleQuote = false;

        foreach (var ch in input)
        {
            if (ch == '\'' && !inDoubleQuote)
            {
                inSingleQuote = !inSingleQuote;
                current.Append(ch);
            }
            else if (ch == '"' && !inSingleQuote)
            {
                inDoubleQuote = !inDoubleQuote;
                current.Append(ch);
            }
            else if (ch == ';' && !inSingleQuote && !inDoubleQuote)
            {
                segments.Add(current.ToString());
                current.Clear();
            }
            else
            {
                current.Append(ch);
            }
        }

        if (current.Length > 0)
        {
            segments.Add(current.ToString());
        }

        return segments;
    }

    private static bool HasIntegratedSecurity(List<KeyValuePair<string, string>> segments)
    {
        foreach (var (key, val) in segments)
        {
            if (key.Equals("Integrated Security", StringComparison.OrdinalIgnoreCase) &&
                val.Equals("true", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (key.Equals("Trusted_Connection", StringComparison.OrdinalIgnoreCase) &&
                val.Equals("true", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsPasswordKey(string key)
    {
        return key.Equals("Password", StringComparison.OrdinalIgnoreCase) ||
               key.Equals("Pwd", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsAccountKey(string key)
    {
        return key.Equals("AccountKey", StringComparison.OrdinalIgnoreCase);
    }

    private static Finding CreateFinding(
        string configKey,
        string value,
        string sourceFile,
        string patternName,
        string description,
        Severity severity)
    {
        return new Finding
        {
            ConfigKey = configKey,
            Value = Finding.MaskValue(value),
            SourceFile = sourceFile,
            PatternName = patternName,
            Severity = severity,
            Description = description,
            Hash = Finding.ComputeHash(sourceFile, configKey, patternName)
        };
    }

}
