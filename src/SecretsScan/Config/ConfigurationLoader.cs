using System.Text.Json;
using System.Xml.Linq;

namespace SecretsScan.Config;

/// <summary>
/// Holds a configuration value together with the file it originated from.
/// </summary>
public sealed record ConfigValue(string Value, string SourceFile);

/// <summary>
/// Loads and merges <c>appsettings.json</c> and environment-specific
/// configuration files, producing a flat dictionary of config values.
/// </summary>
public sealed class ConfigurationLoader
{
    /// <summary>
    /// Whether any <c>.csproj</c> file in the project directory declares a
    /// <c>&lt;UserSecretsId&gt;</c> element.
    /// </summary>
    public bool HasUserSecrets { get; private set; }

    /// <summary>
    /// The <c>UserSecretsId</c> value from the project file, if present.
    /// </summary>
    public string? UserSecretsId { get; private set; }

    /// <summary>
    /// Loads configuration from a project directory, merging base and
    /// environment-specific settings. Environment values override base values.
    /// Also inspects <c>.csproj</c> files for user-secrets configuration.
    /// </summary>
    /// <param name="projectPath">
    /// Directory containing <c>appsettings.json</c> and optional
    /// <c>appsettings.{environment}.json</c>.
    /// </param>
    /// <param name="environment">
    /// The environment name (e.g. <c>Production</c>, <c>Development</c>).
    /// Defaults to <c>Production</c>.
    /// </param>
    /// <returns>
    /// A dictionary mapping flat configuration keys to their values and source files.
    /// </returns>
    public Dictionary<string, ConfigValue> LoadConfiguration(
        string projectPath,
        string environment = "Production")
    {
        var result = new Dictionary<string, ConfigValue>(StringComparer.OrdinalIgnoreCase);

        // --- Base appsettings.json ---
        var basePath = Path.Combine(projectPath, "appsettings.json");
        if (File.Exists(basePath))
        {
            MergeFile(basePath, result);
        }

        // --- Environment-specific appsettings ---
        var envPath = Path.Combine(projectPath, $"appsettings.{environment}.json");
        if (File.Exists(envPath))
        {
            MergeFile(envPath, result);
        }

        // --- Detect UserSecretsId in .csproj files ---
        DetectUserSecrets(projectPath);

        return result;
    }

    private static void MergeFile(string filePath, Dictionary<string, ConfigValue> target)
    {
        try
        {
            var json = File.ReadAllText(filePath);
            using var doc = JsonDocument.Parse(json, new JsonDocumentOptions
            {
                CommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true
            });

            var flat = ConfigFlattener.Flatten(doc);

            foreach (var (key, value) in flat)
            {
                // Later files override earlier ones (environment overrides base).
                target[key] = new ConfigValue(value, filePath);
            }
        }
        catch (JsonException ex)
        {
            Console.Error.WriteLine($"Warning: Failed to parse JSON in '{filePath}', skipping file. {ex.Message}");
        }
        catch (IOException ex)
        {
            Console.Error.WriteLine($"Warning: Failed to read '{filePath}', skipping file. {ex.Message}");
        }
    }

    private void DetectUserSecrets(string projectPath)
    {
        HasUserSecrets = false;
        UserSecretsId = null;

        var csprojFiles = Directory.EnumerateFiles(projectPath, "*.csproj", SearchOption.TopDirectoryOnly);

        foreach (var csprojFile in csprojFiles)
        {
            try
            {
                var xdoc = XDocument.Load(csprojFile);
                var secretsIdElement = xdoc
                    .Descendants("UserSecretsId")
                    .FirstOrDefault();

                if (secretsIdElement is not null && !string.IsNullOrWhiteSpace(secretsIdElement.Value))
                {
                    HasUserSecrets = true;
                    UserSecretsId = secretsIdElement.Value.Trim();
                    return; // Use the first one found.
                }
            }
            catch (Exception)
            {
                // Malformed csproj — skip silently.
            }
        }
    }
}
