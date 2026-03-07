# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2024-01-01

### Added

- Initial release of dotnet-secrets-scan
- Configuration hierarchy support (appsettings.json + environment-specific overlays)
- Pattern-based detection for Azure AD, AWS, JWT, SendGrid, Stripe, and generic secrets
- Connection string parsing with Password, Pwd, and AccountKey detection
- Shannon entropy analysis for detecting unknown high-entropy secrets
- Placeholder recognition to suppress false positives (env vars, Key Vault refs, TODO markers)
- Baseline support for suppressing known findings with SHA-256 hashing
- Table and JSON output formatters
- CI mode with non-zero exit code on findings
- User Secrets hint when .csproj contains UserSecretsId
- `scan`, `baseline`, and `patterns` CLI commands
