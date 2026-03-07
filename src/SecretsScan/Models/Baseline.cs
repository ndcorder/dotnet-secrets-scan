using System.Text.Json;
using System.Text.Json.Serialization;

namespace SecretsScan.Models;

/// <summary>
/// Represents a single entry in the baseline file, recording an
/// acknowledged finding that should be excluded from future scans.
/// </summary>
public sealed class BaselineEntry
{
    public required string Hash { get; set; }
    public required string ConfigKey { get; set; }
    public required string SourceFile { get; set; }
    public required string Reason { get; set; }
    public DateTime AddedAt { get; set; } = DateTime.UtcNow;
}

/// <summary>
/// Manages a baseline of acknowledged findings. Findings whose hash
/// appears in the baseline are excluded from scan results.
/// </summary>
public sealed class Baseline
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public List<BaselineEntry> Entries { get; set; } = [];

    /// <summary>
    /// Loads a baseline from a JSON file. Returns an empty baseline
    /// if the file does not exist.
    /// </summary>
    public static Baseline Load(string path)
    {
        if (!File.Exists(path))
        {
            return new Baseline();
        }

        try
        {
            var json = File.ReadAllText(path);
            return JsonSerializer.Deserialize<Baseline>(json, JsonOptions)
                   ?? new Baseline();
        }
        catch (JsonException)
        {
            Console.Error.WriteLine($"Warning: Failed to parse baseline file '{path}', starting with empty baseline.");
            return new Baseline();
        }
    }

    /// <summary>
    /// Saves the baseline to a JSON file, creating the directory if needed.
    /// </summary>
    public void Save(string path)
    {
        try
        {
            var directory = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            var json = JsonSerializer.Serialize(this, JsonOptions);
            File.WriteAllText(path, json);
        }
        catch (IOException ex)
        {
            Console.Error.WriteLine($"Error: Failed to save baseline file '{path}'. {ex.Message}");
        }
        catch (UnauthorizedAccessException ex)
        {
            Console.Error.WriteLine($"Error: Failed to save baseline file '{path}'. {ex.Message}");
        }
    }

    /// <summary>
    /// Returns true if the baseline contains an entry with the given hash.
    /// </summary>
    public bool ContainsHash(string hash)
    {
        return Entries.Any(e =>
            string.Equals(e.Hash, hash, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Adds a new entry to the baseline if it does not already exist.
    /// </summary>
    public void AddEntry(BaselineEntry entry)
    {
        if (!ContainsHash(entry.Hash))
        {
            Entries.Add(entry);
        }
    }
}
