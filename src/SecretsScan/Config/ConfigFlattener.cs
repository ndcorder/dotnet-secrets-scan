using System.Text.Json;

namespace SecretsScan.Config;

/// <summary>
/// Recursively flattens a <see cref="JsonDocument"/> into a dictionary of
/// colon-delimited keys (matching the .NET configuration key convention).
/// </summary>
public static class ConfigFlattener
{
    /// <summary>
    /// Walks the entire <paramref name="doc"/> and returns a flat
    /// <c>Dictionary&lt;string, string&gt;</c> where keys use the
    /// <c>Section:SubSection:Key</c> notation.
    /// Array elements are indexed numerically (<c>Section:0:Key</c>).
    /// </summary>
    public static Dictionary<string, string> Flatten(JsonDocument doc)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        FlattenElement(doc.RootElement, prefix: string.Empty, result);
        return result;
    }

    private static void FlattenElement(JsonElement element, string prefix, Dictionary<string, string> result)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var property in element.EnumerateObject())
                {
                    var key = string.IsNullOrEmpty(prefix)
                        ? property.Name
                        : $"{prefix}:{property.Name}";
                    FlattenElement(property.Value, key, result);
                }
                break;

            case JsonValueKind.Array:
                var index = 0;
                foreach (var item in element.EnumerateArray())
                {
                    var key = string.IsNullOrEmpty(prefix)
                        ? index.ToString()
                        : $"{prefix}:{index}";
                    FlattenElement(item, key, result);
                    index++;
                }
                break;

            case JsonValueKind.String:
                result[prefix] = element.GetString()!;
                break;

            case JsonValueKind.Number:
                result[prefix] = element.GetRawText();
                break;

            case JsonValueKind.True:
            case JsonValueKind.False:
                result[prefix] = element.GetBoolean().ToString();
                break;

            case JsonValueKind.Null:
                result[prefix] = string.Empty;
                break;

            // Undefined — skip silently
            default:
                break;
        }
    }
}
