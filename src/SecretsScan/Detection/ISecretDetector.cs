using SecretsScan.Models;

namespace SecretsScan.Detection;

/// <summary>
/// Detects potential secrets in configuration key-value pairs.
/// </summary>
public interface ISecretDetector
{
    /// <summary>
    /// Analyzes a configuration key-value pair and returns any findings.
    /// </summary>
    /// <param name="configKey">The configuration key (e.g. "ConnectionStrings:Default").</param>
    /// <param name="value">The configuration value.</param>
    /// <param name="sourceFile">The source file where this configuration was found.</param>
    /// <returns>Zero or more findings for the given key-value pair.</returns>
    IEnumerable<Finding> Detect(string configKey, string value, string sourceFile);
}
