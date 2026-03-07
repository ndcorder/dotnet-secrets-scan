using SecretsScan.Models;

namespace SecretsScan.Formatters;

/// <summary>
/// Formats and outputs a collection of <see cref="Finding"/> results.
/// </summary>
public interface IOutputFormatter
{
    /// <summary>
    /// Renders the supplied findings to the appropriate output destination.
    /// </summary>
    /// <param name="findings">The detected-secret findings to display.</param>
    /// <param name="baselinePath">
    /// Optional path to a baseline file that was used for comparison, shown
    /// in the output when relevant.
    /// </param>
    void Format(IEnumerable<Finding> findings, string? baselinePath);
}
