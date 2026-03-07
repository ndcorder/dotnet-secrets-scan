# dotnet-secrets-scan

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A .NET-aware secret scanner that understands ASP.NET Core configuration patterns. Detects hardcoded secrets in `appsettings.json`, `appsettings.*.json`, `web.config`, and other .NET configuration files.

## Why not gitleaks?

Tools like gitleaks and truffleHog are excellent general-purpose secret scanners, but they lack awareness of .NET configuration conventions:

- **They don't understand `appsettings.json` structure.** A key like `ConnectionStrings:DefaultConnection` with a value containing `Password=` is a high-severity finding in production config, but may be acceptable in `appsettings.Development.json` pointing at a local database.
- **They miss .NET-specific patterns.** Azure SDK connection strings, Data Protection key paths, Identity Server signing credentials, and `IConfiguration`-bound secrets all follow conventions that generic scanners overlook.
- **They produce excessive noise.** Without understanding that `"DefaultConnection": "Server=(localdb)\\..."` is a local dev database, generic scanners flag every connection string, training teams to ignore alerts.
- **No baseline workflow for .NET projects.** `dotnet-secrets-scan` provides a first-class baseline mechanism so you can suppress known findings and only alert on new secrets introduced in a PR.

`dotnet-secrets-scan` is purpose-built for .NET repositories. It complements (not replaces) general-purpose scanners by providing deep .NET configuration awareness.

## Installation

```bash
dotnet tool install -g dotnet-secrets-scan
```

## Quick Start

Scan the current directory:

```bash
dotnet-secrets-scan scan
```

Scan a specific path:

```bash
dotnet-secrets-scan scan --path ./src/MyApp
```

Output results as JSON (useful for CI):

```bash
dotnet-secrets-scan scan --output json
```

Create a baseline of known findings:

```bash
dotnet-secrets-scan baseline --create
```

Scan using a baseline (only report new findings):

```bash
dotnet-secrets-scan scan --baseline .secrets-baseline.json
```

## Pattern Reference

| Pattern | Description | Example Match |
|-|-|-|
| SQL Password | Connection strings with `Password=` or `Pwd=` | `"Server=prod;Password=s3cret"` |
| Azure Storage Key | Azure Storage account keys | `"AccountKey=base64encodedkey..."` |
| Azure AD Client Secret | Azure Active Directory client secrets | `"ClientSecret": "abc~def..."` |
| AWS Access Key | AWS access key IDs (`AKIA...`) | `"AccessKeyId": "AKIAIOSFODNN7EXAMPLE"` |
| JWT Signing Key | JWT symmetric signing keys | `"SigningKey": "my-super-secret-key-256-bits"` |
| SendGrid Key | SendGrid API keys (`SG.`) | `"SendGridKey": "SG.xxxxxx.xxxxxx"` |
| Stripe Secret | Stripe secret keys (`sk_live_`) | `"StripeKey": "sk_live_abc123..."` |
| Generic Secret Key | Common secret key names with literal values | `"ApiSecret": "hardcoded-value"` |
| High Entropy | High-entropy strings in secret-like fields | `"Token": "a1b2c3d4e5f6..."` |

## Baseline Workflow

The baseline workflow lets you acknowledge existing secrets and only fail CI on newly introduced ones:

1. **Generate a baseline** of current findings:
   ```bash
   dotnet-secrets-scan baseline --create -o .secrets-baseline.json
   ```

2. **Commit the baseline** to your repository:
   ```bash
   git add .secrets-baseline.json
   git commit -m "Add secrets scan baseline"
   ```

3. **Scan against the baseline** in CI:
   ```bash
   dotnet-secrets-scan scan --baseline .secrets-baseline.json --fail-on-new
   ```

New secrets that are not in the baseline will cause a non-zero exit code, while previously baselined findings are suppressed.

## CI Example

### GitHub Actions

```yaml
name: Secret Scan

on: [push, pull_request]

jobs:
  secrets-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Setup .NET
        uses: actions/setup-dotnet@v4
        with:
          dotnet-version: '8.0.x'

      - name: Install dotnet-secrets-scan
        run: dotnet tool install -g dotnet-secrets-scan

      - name: Run secret scan
        run: dotnet-secrets-scan scan --baseline .secrets-baseline.json --fail-on-new --output json
```

### Azure DevOps

```yaml
steps:
  - task: UseDotNet@2
    inputs:
      version: '8.0.x'

  - script: dotnet tool install -g dotnet-secrets-scan
    displayName: 'Install dotnet-secrets-scan'

  - script: dotnet-secrets-scan scan --baseline .secrets-baseline.json --fail-on-new
    displayName: 'Scan for secrets'
```

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.
