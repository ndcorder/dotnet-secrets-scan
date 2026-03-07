using System.Text.Json;
using System.Text.Json.Serialization;
using SecretsScan.Models;

namespace SecretsScan.Formatters;

/// <summary>
/// Renders findings as a pretty-printed JSON array to standard output.
/// </summary>
public sealed class JsonFormatter : IOutputFormatter
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) },
        DefaultIgnoreCondition = JsonIgnoreCondition.Never
    };

    /// <inheritdoc />
    public void Format(IEnumerable<Finding> findings, string? baselinePath)
    {
        var list = findings.ToList();
        var json = JsonSerializer.Serialize(list, SerializerOptions);
        Console.Out.WriteLine(json);
    }
}
