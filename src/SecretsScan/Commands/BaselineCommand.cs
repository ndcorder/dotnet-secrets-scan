using System.ComponentModel;
using SecretsScan.Config;
using SecretsScan.Detection;
using SecretsScan.Models;
using Spectre.Console;
using Spectre.Console.Cli;

namespace SecretsScan.Commands;

public sealed class BaselineSettings : CommandSettings
{
    [CommandArgument(0, "[path]")]
    [Description("Path to the project directory to scan. Defaults to the current directory.")]
    public string? Path { get; init; }

    [CommandOption("--environment")]
    [Description("Configuration environment name.")]
    [DefaultValue("Production")]
    public string Environment { get; init; } = "Production";

    [CommandOption("--output")]
    [Description("Output path for the baseline file.")]
    [DefaultValue(".secrets-baseline.json")]
    public string Output { get; init; } = ".secrets-baseline.json";
}

public sealed class BaselineCommand : Command<BaselineSettings>
{
    protected override int Execute(
        CommandContext context,
        BaselineSettings settings,
        CancellationToken cancellationToken)
    {
        var projectPath = settings.Path ?? Directory.GetCurrentDirectory();
        projectPath = System.IO.Path.GetFullPath(projectPath);

        if (!Directory.Exists(projectPath))
        {
            AnsiConsole.MarkupLine($"[red]Error:[/] Directory not found: {projectPath}");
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

        // Build all detectors (including entropy for full coverage)
        var detectors = new List<ISecretDetector>
        {
            new PatternDetector(),
            new ConnectionStringDetector(),
            new EntropyDetector()
        };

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

        // Resolve output path relative to project directory
        var outputPath = System.IO.Path.IsPathRooted(settings.Output)
            ? settings.Output
            : System.IO.Path.Combine(projectPath, settings.Output);

        // Create baseline from all findings
        var baseline = new Baseline();

        foreach (var finding in allFindings)
        {
            baseline.AddEntry(new BaselineEntry
            {
                Hash = finding.Hash,
                ConfigKey = finding.ConfigKey,
                SourceFile = finding.SourceFile,
                Reason = $"Initial baseline created on {DateTime.UtcNow:yyyy-MM-dd}"
            });
        }

        baseline.Save(outputPath);

        AnsiConsole.MarkupLine(
            $"[green]Baseline created:[/] {outputPath} ({baseline.Entries.Count} entries)");

        return 0;
    }
}
