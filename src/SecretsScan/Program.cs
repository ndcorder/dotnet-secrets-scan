using SecretsScan.Commands;
using Spectre.Console.Cli;

var app = new CommandApp<ScanCommand>();

app.Configure(config =>
{
    config.SetApplicationName("dotnet-secrets-scan");
    config.SetApplicationVersion("0.1.0");

    config.AddCommand<ScanCommand>("scan")
        .WithDescription("Scan configuration files for hardcoded secrets.");

    config.AddCommand<BaselineCommand>("baseline")
        .WithDescription("Create a baseline file from all current findings.");

    config.AddCommand<PatternsCommand>("patterns")
        .WithDescription("List all registered detection patterns.");
});

return app.Run(args);
