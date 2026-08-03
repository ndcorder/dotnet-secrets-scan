using SecretsScan.Detection;
using SecretsScan.Models;
using Spectre.Console;
using Spectre.Console.Cli;

namespace SecretsScan.Commands;

public sealed class PatternsSettings : CommandSettings
{
}

public sealed class PatternsCommand : Command<PatternsSettings>
{
    protected override int Execute(
        CommandContext context,
        PatternsSettings settings,
        CancellationToken cancellationToken)
    {
        var table = new Table()
            .Border(TableBorder.Rounded)
            .Title("[bold]Registered Detection Patterns[/]");

        table.AddColumn("[bold]Name[/]");
        table.AddColumn("[bold]Type[/]");
        table.AddColumn("[bold]Pattern[/]");
        table.AddColumn("[bold]Severity[/]");
        table.AddColumn("[bold]Description[/]");

        // Pattern detector patterns
        foreach (var pattern in PatternDetector.GetPatterns())
        {
            var type = pattern.KeyPattern is not null ? "Key" : "Value";
            var regex = pattern.KeyPattern ?? pattern.ValuePattern ?? "-";

            table.AddRow(
                Markup.Escape(pattern.Name),
                type,
                Markup.Escape(regex),
                FormatSeverity(pattern.Severity),
                Markup.Escape(pattern.Description));
        }

        // Connection string detector patterns
        foreach (var pattern in ConnectionStringDetector.GetPatterns())
        {
            var type = pattern.KeyPattern is not null ? "Key" : "Value";
            var regex = pattern.KeyPattern ?? pattern.ValuePattern ?? "-";

            table.AddRow(
                Markup.Escape(pattern.Name),
                type,
                Markup.Escape(regex),
                FormatSeverity(pattern.Severity),
                Markup.Escape(pattern.Description));
        }

        // Entropy detector
        table.AddRow(
            "High Entropy String",
            "Value",
            "[dim]Shannon entropy >= threshold[/]",
            FormatSeverity(Severity.Warning),
            "Detects values with high randomness that may be secrets.");

        AnsiConsole.Write(table);

        return 0;
    }

    private static string FormatSeverity(Severity severity)
    {
        return severity switch
        {
            Severity.Critical => "[red bold]Critical[/]",
            Severity.Error => "[red]Error[/]",
            Severity.Warning => "[yellow]Warning[/]",
            Severity.Info => "[blue]Info[/]",
            _ => severity.ToString()
        };
    }
}
