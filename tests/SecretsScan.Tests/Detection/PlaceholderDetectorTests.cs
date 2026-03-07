using FluentAssertions;
using SecretsScan.Detection;
using Xunit;

namespace SecretsScan.Tests.Detection;

public class PlaceholderDetectorTests
{
    // -------------------------------------------------------
    // Should return TRUE (is a placeholder)
    // -------------------------------------------------------

    [Fact]
    public void IsPlaceholder_EmptyString_ShouldReturnTrue()
    {
        PlaceholderDetector.IsPlaceholder("").Should().BeTrue();
    }

    [Fact]
    public void IsPlaceholder_Null_ShouldReturnTrue()
    {
        PlaceholderDetector.IsPlaceholder(null).Should().BeTrue();
    }

    [Fact]
    public void IsPlaceholder_WhitespaceOnly_ShouldReturnTrue()
    {
        PlaceholderDetector.IsPlaceholder("   ").Should().BeTrue();
    }

    [Fact]
    public void IsPlaceholder_DollarBraceEnvVar_ShouldReturnTrue()
    {
        PlaceholderDetector.IsPlaceholder("${ENV_VAR}").Should().BeTrue();
    }

    [Fact]
    public void IsPlaceholder_DollarBraceNested_ShouldReturnTrue()
    {
        PlaceholderDetector.IsPlaceholder("${API_KEY_FROM_ENV}").Should().BeTrue();
    }

    [Fact]
    public void IsPlaceholder_PercentEnvVar_ShouldReturnTrue()
    {
        PlaceholderDetector.IsPlaceholder("%ENV_VAR%").Should().BeTrue();
    }

    [Fact]
    public void IsPlaceholder_PercentEnvVarWithUnderscore_ShouldReturnTrue()
    {
        PlaceholderDetector.IsPlaceholder("%MY_SECRET_KEY%").Should().BeTrue();
    }

    [Fact]
    public void IsPlaceholder_KeyVaultReference_ShouldReturnTrue()
    {
        PlaceholderDetector.IsPlaceholder(
            "@Microsoft.KeyVault(SecretUri=https://myvault.vault.azure.net/secrets/mysecret)"
        ).Should().BeTrue();
    }

    [Fact]
    public void IsPlaceholder_KeyVaultReference_CaseInsensitive_ShouldReturnTrue()
    {
        PlaceholderDetector.IsPlaceholder(
            "@microsoft.keyvault(SecretUri=https://myvault.vault.azure.net/secrets/mysecret)"
        ).Should().BeTrue();
    }

    [Fact]
    public void IsPlaceholder_ChangeMe_ShouldReturnTrue()
    {
        PlaceholderDetector.IsPlaceholder("CHANGE_ME").Should().BeTrue();
    }

    [Fact]
    public void IsPlaceholder_YourSecretHere_ShouldReturnTrue()
    {
        PlaceholderDetector.IsPlaceholder("your-secret-here").Should().BeTrue();
    }

    [Fact]
    public void IsPlaceholder_YourApiKeyHere_ShouldReturnTrue()
    {
        PlaceholderDetector.IsPlaceholder("your-api-key-here").Should().BeTrue();
    }

    [Fact]
    public void IsPlaceholder_TODO_ShouldReturnTrue()
    {
        PlaceholderDetector.IsPlaceholder("TODO").Should().BeTrue();
    }

    [Fact]
    public void IsPlaceholder_TodoLowerCase_ShouldReturnTrue()
    {
        PlaceholderDetector.IsPlaceholder("todo: replace this").Should().BeTrue();
    }

    [Fact]
    public void IsPlaceholder_Localhost_ShouldReturnTrue()
    {
        PlaceholderDetector.IsPlaceholder("localhost").Should().BeTrue();
    }

    [Fact]
    public void IsPlaceholder_LocalhostUpperCase_ShouldReturnTrue()
    {
        PlaceholderDetector.IsPlaceholder("LOCALHOST").Should().BeTrue();
    }

    [Fact]
    public void IsPlaceholder_Loopback_ShouldReturnTrue()
    {
        PlaceholderDetector.IsPlaceholder("127.0.0.1").Should().BeTrue();
    }

    [Fact]
    public void IsPlaceholder_LocalDb_ShouldReturnTrue()
    {
        PlaceholderDetector.IsPlaceholder("(localdb)").Should().BeTrue();
    }

    [Fact]
    public void IsPlaceholder_LocalDbInConnectionString_ShouldReturnTrue()
    {
        PlaceholderDetector.IsPlaceholder(@"(localdb)\MSSQLLocalDB").Should().BeTrue();
    }

    [Fact]
    public void IsPlaceholder_PlaceholderToken_ShouldReturnTrue()
    {
        PlaceholderDetector.IsPlaceholder("PLACEHOLDER_VALUE").Should().BeTrue();
    }

    [Fact]
    public void IsPlaceholder_ExampleToken_ShouldReturnTrue()
    {
        PlaceholderDetector.IsPlaceholder("EXAMPLE_KEY").Should().BeTrue();
    }

    [Fact]
    public void IsPlaceholder_XxxToken_ShouldReturnTrue()
    {
        PlaceholderDetector.IsPlaceholder("XXX-replace-me").Should().BeTrue();
    }

    // -------------------------------------------------------
    // Should return FALSE (is NOT a placeholder)
    // -------------------------------------------------------

    [Fact]
    public void IsPlaceholder_ActualPassword_ShouldReturnFalse()
    {
        PlaceholderDetector.IsPlaceholder("actual-real-password-123").Should().BeFalse();
    }

    [Fact]
    public void IsPlaceholder_StripeLiveKey_ShouldReturnFalse()
    {
        PlaceholderDetector.IsPlaceholder("sk_live_abc123def456").Should().BeFalse();
    }

    [Fact]
    public void IsPlaceholder_Base64Key_ShouldReturnFalse()
    {
        PlaceholderDetector.IsPlaceholder("dGhpcyBpcyBhIGZha2UgYmFzZTY0").Should().BeFalse();
    }

    [Fact]
    public void IsPlaceholder_GuidLikeValue_ShouldReturnFalse()
    {
        PlaceholderDetector.IsPlaceholder("a1b2c3d4-e5f6-7890-abcd-ef1234567890").Should().BeFalse();
    }

    [Fact]
    public void IsPlaceholder_RandomString_ShouldReturnFalse()
    {
        PlaceholderDetector.IsPlaceholder("Kx7mP2nQ9rW4vB8j").Should().BeFalse();
    }

    [Fact]
    public void IsPlaceholder_ProductionPassword_ShouldReturnFalse()
    {
        PlaceholderDetector.IsPlaceholder("Pr0dP@ssw0rd!").Should().BeFalse();
    }
}
