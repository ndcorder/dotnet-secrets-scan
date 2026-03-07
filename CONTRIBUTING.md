# Contributing to dotnet-secrets-scan

Thank you for your interest in contributing!

## Getting Started

1. Fork the repository
2. Clone your fork: `git clone https://github.com/YOUR_USERNAME/dotnet-secrets-scan.git`
3. Create a branch: `git checkout -b feature/my-feature`
4. Install .NET 8.0 SDK

## Development

```bash
dotnet build
dotnet test
```

## Adding Detection Patterns

To add a new secret detection pattern:

1. Add a `SecretPattern` entry to `PatternDetector.cs` (for regex-based patterns) or `ConnectionStringDetector.cs` (for connection string fields)
2. Add tests in the corresponding test file with at least 2 positive and 2 negative cases
3. Update the pattern reference table in `README.md`

## Pull Requests

- Keep PRs focused on a single change
- Ensure all tests pass (`dotnet test`)
- Add tests for new functionality
- Update documentation as needed

## Reporting Issues

Please use GitHub Issues to report bugs or suggest features. Include:
- Steps to reproduce
- Expected vs actual behavior
- .NET version (`dotnet --version`)

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
