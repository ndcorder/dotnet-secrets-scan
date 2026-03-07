namespace SecretsScan.Models;

/// <summary>
/// Defines a pattern for detecting secrets in configuration.
/// At least one of <see cref="KeyPattern"/> or <see cref="ValuePattern"/> must be non-null.
/// </summary>
public sealed record SecretPattern
{
    public required string Name { get; init; }

    /// <summary>
    /// Regex pattern for matching configuration key names. Nullable.
    /// </summary>
    public string? KeyPattern { get; init; }

    /// <summary>
    /// Regex pattern for matching configuration values. Nullable.
    /// </summary>
    public string? ValuePattern { get; init; }

    public required Severity Severity { get; init; }

    public required string Description { get; init; }

    public SecretPattern()
    {
        // required properties are set via init; validation runs in the static constructor
        // of each detector that registers patterns.
    }

    /// <summary>
    /// Validates that at least one of KeyPattern or ValuePattern is provided.
    /// </summary>
    public void Validate()
    {
        if (KeyPattern is null && ValuePattern is null)
        {
            throw new ArgumentException(
                $"SecretPattern '{Name}' must have at least one of KeyPattern or ValuePattern set.");
        }
    }
}
