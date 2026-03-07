using SecretsScan.Models;
using Spectre.Console;

namespace SecretsScan.Formatters;

/// <summary>
/// Renders findings as a colour-coded Spectre.Console table.
/// </summary>
public sealed class TableFormatter : IOutputFormatter
{
    /// <inheritdoc />
    public void Format(IEnumerable<Finding> findings, string? baselinePath)
    {
        var list = findings.ToList();

        if (list.Count == 0)
        {
            AnsiConsole.MarkupLine("[green]No secrets detected.[/]");
            return;
        }

        var table = new Table()
            .Border(TableBorder.Rounded)
            .Title("[bold]Secrets Scan Results[/]")
            .AddColumn(new TableColumn("[bold]Severity[/]").Centered())
            .AddColumn(new TableColumn("[bold]File[/]"))
            .AddColumn(new TableColumn("[bold]Key[/]"))
            .AddColumn(new TableColumn("[bold]Pattern[/]"))
            .AddColumn(new TableColumn("[bold]Value[/]"));

        foreach (var finding in list)
        {
            var severityMarkup = FormatSeverity(finding.Severity);

            table.AddRow(
                severityMarkup,
                Markup.Escape(finding.SourceFile),
                Markup.Escape(finding.ConfigKey),
                Markup.Escape(finding.PatternName),
                Markup.Escape(finding.Value));
        }

        AnsiConsole.Write(table);

        if (baselinePath is not null)
        {
            AnsiConsole.MarkupLine($"[dim]Baseline: {Markup.Escape(baselinePath)}[/]");
        }

        // Summary
        var critical = list.Count(f => f.Severity == Severity.Critical);
        var errors = list.Count(f => f.Severity == Severity.Error);
        var warnings = list.Count(f => f.Severity == Severity.Warning);
        var info = list.Count(f => f.Severity == Severity.Info);

        AnsiConsole.MarkupLine(
            $"\n[bold]Total: {list.Count}[/]  " +
            $"[red]Critical: {critical}[/]  " +
            $"[yellow]Error: {errors}[/]  " +
            $"[blue]Warning: {warnings}[/]  " +
            $"[grey]Info: {info}[/]");
    }

    private static string FormatSeverity(Severity severity) => severity switch
    {
        Severity.Critical => "[bold red]Critical[/]",
        Severity.Error => "[yellow]Error[/]",
        Severity.Warning => "[blue]Warning[/]",
        Severity.Info => "[grey]Info[/]",
        _ => severity.ToString()
    };

}
