using System.ComponentModel;
using SecretsScan.Config;
using SecretsScan.Detection;
using SecretsScan.Formatters;
using SecretsScan.Models;
using Spectre.Console;
using Spectre.Console.Cli;

namespace SecretsScan.Commands;

public sealed class ScanSettings : CommandSettings
{
    [CommandArgument(0, "[path]")]
    [Description("Path to the project directory to scan. Defaults to the current directory.")]
    public string? Path { get; init; }

    [CommandOption("--format")]
    [Description("Output format: table or json.")]
    [DefaultValue("table")]
    public string Format { get; init; } = "table";

    [CommandOption("--severity")]
    [Description("Minimum severity to report: info, warning, error, or critical.")]
    [DefaultValue("warning")]
    public string Severity { get; init; } = "warning";

    [CommandOption("--environment")]
    [Description("Configuration environment name.")]
    [DefaultValue("Production")]
    public string Environment { get; init; } = "Production";

    [CommandOption("--no-entropy")]
    [Description("Disable entropy-based detection.")]
    [DefaultValue(false)]
    public bool NoEntropy { get; init; }

    [CommandOption("--baseline")]
    [Description("Path to the baseline file.")]
    [DefaultValue(".secrets-baseline.json")]
    public string Baseline { get; init; } = ".secrets-baseline.json";

    [CommandOption("--update-baseline")]
    [Description("Add newly found findings to the baseline file.")]
    [DefaultValue(false)]
    public bool UpdateBaseline { get; init; }

    [CommandOption("--ci")]
    [Description("CI mode: return exit code 1 when findings are detected.")]
    [DefaultValue(false)]
    public bool Ci { get; init; }
}

public sealed class ScanCommand : Command<ScanSettings>
{
    protected override int Execute(
        CommandContext context,
        ScanSettings settings,
        CancellationToken cancellationToken)
    {
        var projectPath = settings.Path ?? Directory.GetCurrentDirectory();
        projectPath = System.IO.Path.GetFullPath(projectPath);

        if (!Directory.Exists(projectPath))
        {
            AnsiConsole.MarkupLine($"[red]Error:[/] Directory not found: {projectPath}");
            return 1;
        }

        // Parse minimum severity
        if (!Enum.TryParse<Severity>(settings.Severity, ignoreCase: true, out var minSeverity))
        {
            AnsiConsole.MarkupLine(
                $"[red]Error:[/] Invalid severity '{settings.Severity}'. " +
                "Valid values: info, warning, error, critical.");
            return 1;
        }

        // Load configuration
        var loader = new ConfigurationLoader();
        var configEntries = loader.LoadConfiguration(projectPath, settings.Environment);

        if (configEntries.Count == 0)
        {
            AnsiConsole.MarkupLine("[yellow]No configuration files found in the specified path.[/]");
            return 0;
        }

        // Build detector list
        var detectors = new List<ISecretDetector>
        {
            new PatternDetector(),
            new ConnectionStringDetector()
        };

        if (!settings.NoEntropy)
        {
            detectors.Add(new EntropyDetector());
        }

        // Run all detectors on all config entries
        var allFindings = new List<Finding>();

        foreach (var (configKey, configValue) in configEntries)
        {
            foreach (var detector in detectors)
            {
                var findings = detector.Detect(configKey, configValue.Value, configValue.SourceFile);
                allFindings.AddRange(findings);
            }
        }

        // Filter by minimum severity
        var filteredFindings = allFindings
            .Where(f => f.Severity >= minSeverity)
            .ToList();

        // Resolve baseline path relative to project directory
        var baselinePath = System.IO.Path.IsPathRooted(settings.Baseline)
            ? settings.Baseline
            : System.IO.Path.Combine(projectPath, settings.Baseline);

        // Load baseline and suppress matching findings
        var baseline = Baseline.Load(baselinePath);
        var baselineExists = File.Exists(baselinePath);

        var newFindings = filteredFindings
            .Where(f => !baseline.ContainsHash(f.Hash))
            .ToList();

        var suppressedCount = filteredFindings.Count - newFindings.Count;

        // Update baseline if requested
        if (settings.UpdateBaseline)
        {
            foreach (var finding in newFindings)
            {
                baseline.AddEntry(new BaselineEntry
                {
                    Hash = finding.Hash,
                    ConfigKey = finding.ConfigKey,
                    SourceFile = finding.SourceFile,
                    Reason = $"Auto-added by scan on {DateTime.UtcNow:yyyy-MM-dd}"
                });
            }

            baseline.Save(baselinePath);
            AnsiConsole.MarkupLine(
                $"[green]Baseline updated:[/] {baselinePath}");
        }

        // Format output
        IOutputFormatter formatter = settings.Format.ToLowerInvariant() switch
        {
            "json" => new JsonFormatter(),
            _ => new TableFormatter()
        };

        formatter.Format(newFindings, baselineExists ? baselinePath : null);

        // Summary
        if (suppressedCount > 0)
        {
            AnsiConsole.MarkupLine(
                $"[dim]{suppressedCount} finding(s) suppressed by baseline.[/]");
        }

        // User secrets hint
        if (loader.UserSecretsId is not null)
        {
            AnsiConsole.WriteLine();
            AnsiConsole.MarkupLine(
                "[blue]Hint:[/] This project has a UserSecretsId configured. " +
                "Consider moving secrets to user-secrets:");
            AnsiConsole.MarkupLine(
                "[dim]  dotnet user-secrets set \"Key\" \"Value\"[/]");
        }

        // CI exit code
        if (settings.Ci && newFindings.Count > 0)
        {
            return 1;
        }

        return 0;
    }
}
