using FluentAssertions;
using SecretsScan.Detection;
using SecretsScan.Models;
using Xunit;

namespace SecretsScan.Tests.Detection;

public class PatternDetectorTests
{
    private readonly PatternDetector _sut = new();
    private const string TestFile = "appsettings.json";

    // -------------------------------------------------------
    // Azure AD Client Secret
    // -------------------------------------------------------

    [Fact]
    public void Detect_AzureAdClientSecret_WithRealValue_ShouldDetect()
    {
        var findings = _sut.Detect("AzureAd:ClientSecret", "my-super-secret-client-secret-value", TestFile).ToList();

        findings.Should().Contain(f => f.PatternName == "Azure AD Client Secret");
        findings.First(f => f.PatternName == "Azure AD Client Secret").Severity.Should().Be(Severity.Critical);
    }

    [Fact]
    public void Detect_AzureAdClientSecret_WithNestedKey_ShouldDetect()
    {
        var findings = _sut.Detect("Authentication:AzureAd:ClientSecret", "real-secret-value-here", TestFile).ToList();

        findings.Should().Contain(f => f.PatternName == "Azure AD Client Secret");
    }

    [Fact]
    public void Detect_AzureAdClientSecret_WithEnvVarPlaceholder_ShouldNotDetect()
    {
        var findings = _sut.Detect("AzureAd:ClientSecret", "${CLIENT_SECRET_VAR}", TestFile).ToList();

        findings.Should().NotContain(f => f.PatternName == "Azure AD Client Secret");
    }

    [Fact]
    public void Detect_AzureAdClientSecret_WithUnrelatedKey_ShouldNotDetect()
    {
        var findings = _sut.Detect("SomeOtherKey", "my-super-secret-client-secret-value", TestFile).ToList();

        findings.Should().NotContain(f => f.PatternName == "Azure AD Client Secret");
    }

    [Fact]
    public void Detect_AzureAdClientSecret_WithKeyVaultReference_ShouldNotDetect()
    {
        var findings = _sut.Detect(
            "AzureAd:ClientSecret",
            "@Microsoft.KeyVault(SecretUri=https://myvault.vault.azure.net/secrets/mysecret)",
            TestFile).ToList();

        findings.Should().NotContain(f => f.PatternName == "Azure AD Client Secret");
    }

    // -------------------------------------------------------
    // AWS Access Key
    // -------------------------------------------------------

    [Fact]
    public void Detect_AwsAccessKey_WithValidKey_ShouldDetect()
    {
        var findings = _sut.Detect("SomeConfig:AwsKey", "AKIAIOSFODNN7EXAMPLE", TestFile).ToList();

        findings.Should().Contain(f => f.PatternName == "AWS Access Key");
        findings.First(f => f.PatternName == "AWS Access Key").Severity.Should().Be(Severity.Critical);
    }

    [Fact]
    public void Detect_AwsAccessKey_WithEmbeddedKey_ShouldDetect()
    {
        var findings = _sut.Detect("Config:Key", "prefix_AKIAIOSFODNN7EXAMPLE_suffix", TestFile).ToList();

        findings.Should().Contain(f => f.PatternName == "AWS Access Key");
    }

    [Fact]
    public void Detect_AwsAccessKey_WithNonAwsValue_ShouldNotDetect()
    {
        var findings = _sut.Detect("SomeConfig:Key", "not-an-aws-key", TestFile).ToList();

        findings.Should().NotContain(f => f.PatternName == "AWS Access Key");
    }

    [Fact]
    public void Detect_AwsAccessKey_WithTruncatedPrefix_ShouldNotDetect()
    {
        var findings = _sut.Detect("SomeConfig:Key", "AKIA", TestFile).ToList();

        findings.Should().NotContain(f => f.PatternName == "AWS Access Key");
    }

    [Fact]
    public void Detect_AwsAccessKey_WithShortSuffix_ShouldNotDetect()
    {
        var findings = _sut.Detect("SomeConfig:Key", "AKIA12345", TestFile).ToList();

        findings.Should().NotContain(f => f.PatternName == "AWS Access Key");
    }

    // -------------------------------------------------------
    // JWT Signing Key
    // -------------------------------------------------------

    [Fact]
    public void Detect_JwtSigningKey_WithRealValue_ShouldDetect()
    {
        var findings = _sut.Detect("Jwt:Key", "ThisIsAVeryLongSecretKeyForJwtSigning123!", TestFile).ToList();

        findings.Should().Contain(f => f.PatternName == "JWT Signing Key");
        findings.First(f => f.PatternName == "JWT Signing Key").Severity.Should().Be(Severity.Error);
    }

    [Fact]
    public void Detect_JwtSigningKey_WithTokenSecretKey_ShouldDetect()
    {
        var findings = _sut.Detect("Token:Secret", "my-actual-signing-secret-value", TestFile).ToList();

        findings.Should().Contain(f => f.PatternName == "JWT Signing Key");
    }

    [Fact]
    public void Detect_JwtSigningKey_WithChangeMePlaceholder_ShouldNotDetect()
    {
        var findings = _sut.Detect("Jwt:Key", "CHANGE_ME", TestFile).ToList();

        findings.Should().NotContain(f => f.PatternName == "JWT Signing Key");
    }

    [Fact]
    public void Detect_JwtSigningKey_WithIssuerKey_ShouldNotDetect()
    {
        var findings = _sut.Detect("Jwt:Issuer", "https://example.com", TestFile).ToList();

        findings.Should().NotContain(f => f.PatternName == "JWT Signing Key");
    }

    [Fact]
    public void Detect_JwtSigningKey_WithPercentPlaceholder_ShouldNotDetect()
    {
        var findings = _sut.Detect("Jwt:Key", "%JWT_KEY%", TestFile).ToList();

        findings.Should().NotContain(f => f.PatternName == "JWT Signing Key");
    }

    // -------------------------------------------------------
    // SendGrid Key
    // -------------------------------------------------------

    [Fact]
    public void Detect_SendGridKey_WithValidFormat_ShouldDetect()
    {
        // SG. + 22 chars + . + 43 chars
        var key = "SG.abcdefghijklmnopqrstuv.ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqr";

        var findings = _sut.Detect("Email:ApiKey", key, TestFile).ToList();

        findings.Should().Contain(f => f.PatternName == "SendGrid Key");
        findings.First(f => f.PatternName == "SendGrid Key").Severity.Should().Be(Severity.Critical);
    }

    [Fact]
    public void Detect_SendGridKey_WithAnotherValidKey_ShouldDetect()
    {
        var key = "SG.1234567890abcdef_ghijk.ABCDEFGHIJKLMNOPQRSTUVWXYZ01234567890abcdefg";

        var findings = _sut.Detect("Config:SendGrid", key, TestFile).ToList();

        findings.Should().Contain(f => f.PatternName == "SendGrid Key");
    }

    [Fact]
    public void Detect_SendGridKey_TooShort_ShouldNotDetect()
    {
        var findings = _sut.Detect("Email:ApiKey", "SG.short", TestFile).ToList();

        findings.Should().NotContain(f => f.PatternName == "SendGrid Key");
    }

    [Fact]
    public void Detect_SendGridKey_WithoutPrefix_ShouldNotDetect()
    {
        var findings = _sut.Detect("Email:ApiKey", "abcdefghijklmnopqrstuv.ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqr", TestFile).ToList();

        findings.Should().NotContain(f => f.PatternName == "SendGrid Key");
    }

    // -------------------------------------------------------
    // Stripe Secret Key
    // -------------------------------------------------------

    [Fact]
    public void Detect_StripeSecretKey_WithLiveKey_ShouldDetect()
    {
        // Construct value dynamically to avoid GitHub push protection triggering on the literal
        var stripeKey = "sk_" + "live_" + "abcdefghijklmnopqrstuvwx";
        var findings = _sut.Detect("Stripe:SecretKey", stripeKey, TestFile).ToList();

        findings.Should().Contain(f => f.PatternName == "Stripe Secret Key");
        findings.First(f => f.PatternName == "Stripe Secret Key").Severity.Should().Be(Severity.Critical);
    }

    [Fact]
    public void Detect_StripeSecretKey_WithLongerKey_ShouldDetect()
    {
        var stripeKey = "sk_" + "live_" + "abcdefghijklmnopqrstuvwxyz0123456789";
        var findings = _sut.Detect("Payments:Key", stripeKey, TestFile).ToList();

        findings.Should().Contain(f => f.PatternName == "Stripe Secret Key");
    }

    [Fact]
    public void Detect_StripeSecretKey_TestKey_ShouldNotDetect()
    {
        var findings = _sut.Detect("Stripe:SecretKey", "sk_test_abc", TestFile).ToList();

        findings.Should().NotContain(f => f.PatternName == "Stripe Secret Key");
    }

    [Fact]
    public void Detect_StripeSecretKey_TooShort_ShouldNotDetect()
    {
        var findings = _sut.Detect("Stripe:SecretKey", "sk_live_short", TestFile).ToList();

        findings.Should().NotContain(f => f.PatternName == "Stripe Secret Key");
    }

    // -------------------------------------------------------
    // Generic Secret Key
    // -------------------------------------------------------

    [Fact]
    public void Detect_GenericSecretKey_ApiKeyWithRealValue_ShouldDetect()
    {
        var findings = _sut.Detect("MyService:ApiKey", "abc123def456ghi789", TestFile).ToList();

        findings.Should().Contain(f => f.PatternName == "Generic Secret Key");
        findings.First(f => f.PatternName == "Generic Secret Key").Severity.Should().Be(Severity.Warning);
    }

    [Fact]
    public void Detect_GenericSecretKey_PasswordKeyWithRealValue_ShouldDetect()
    {
        var findings = _sut.Detect("Database:Password", "my-real-password-123", TestFile).ToList();

        findings.Should().Contain(f => f.PatternName == "Generic Secret Key");
    }

    [Fact]
    public void Detect_GenericSecretKey_SecretKeyWithRealValue_ShouldDetect()
    {
        var findings = _sut.Detect("App:Secret", "a-real-secret-value", TestFile).ToList();

        findings.Should().Contain(f => f.PatternName == "Generic Secret Key");
    }

    [Fact]
    public void Detect_GenericSecretKey_ApiKeyWithPlaceholder_ShouldNotDetect()
    {
        var findings = _sut.Detect("MyService:ApiKey", "${API_KEY_FROM_ENV}", TestFile).ToList();

        findings.Should().NotContain(f => f.PatternName == "Generic Secret Key");
    }

    [Fact]
    public void Detect_GenericSecretKey_WithChangeMePlaceholder_ShouldNotDetect()
    {
        var findings = _sut.Detect("MyService:ApiKey", "CHANGE_ME", TestFile).ToList();

        findings.Should().NotContain(f => f.PatternName == "Generic Secret Key");
    }

    [Fact]
    public void Detect_GenericSecretKey_UnrelatedKeyName_ShouldNotDetect()
    {
        var findings = _sut.Detect("Logging:LogLevel:Default", "Information", TestFile).ToList();

        findings.Should().NotContain(f => f.PatternName == "Generic Secret Key");
    }

    // -------------------------------------------------------
    // Cross-cutting concerns
    // -------------------------------------------------------

    [Fact]
    public void Detect_ShouldMaskDetectedValues()
    {
        var findings = _sut.Detect("AzureAd:ClientSecret", "my-super-secret-client-secret-value", TestFile).ToList();

        var finding = findings.First(f => f.PatternName == "Azure AD Client Secret");
        finding.Value.Should().Be("my-s***");
    }

    [Fact]
    public void Detect_ShouldSetSourceFileCorrectly()
    {
        var findings = _sut.Detect("AzureAd:ClientSecret", "real-secret", "appsettings.Production.json").ToList();

        findings.Should().AllSatisfy(f => f.SourceFile.Should().Be("appsettings.Production.json"));
    }

    [Fact]
    public void Detect_ShouldSetConfigKeyCorrectly()
    {
        var findings = _sut.Detect("AzureAd:ClientSecret", "real-secret-value", TestFile).ToList();

        findings.Should().AllSatisfy(f => f.ConfigKey.Should().Be("AzureAd:ClientSecret"));
    }

    [Fact]
    public void Detect_ShouldComputeHashDeterministically()
    {
        var findings1 = _sut.Detect("AzureAd:ClientSecret", "secret-value-1", TestFile).ToList();
        var findings2 = _sut.Detect("AzureAd:ClientSecret", "secret-value-2", TestFile).ToList();

        var hash1 = findings1.First(f => f.PatternName == "Azure AD Client Secret").Hash;
        var hash2 = findings2.First(f => f.PatternName == "Azure AD Client Secret").Hash;

        // Hash is based on sourceFile + configKey + patternName, not on value
        hash1.Should().Be(hash2);
    }

    [Fact]
    public void Detect_MultiplePatternMatches_ShouldReturnAllFindings()
    {
        // "AzureAd:ClientSecret" matches both "Azure AD Client Secret" (key=ClientSecret)
        // and "Generic Secret Key" (key contains Secret)
        var findings = _sut.Detect("AzureAd:ClientSecret", "real-secret-value", TestFile).ToList();

        findings.Should().Contain(f => f.PatternName == "Azure AD Client Secret");
        findings.Should().Contain(f => f.PatternName == "Generic Secret Key");
        findings.Count.Should().BeGreaterThanOrEqualTo(2);
    }

    [Fact]
    public void Detect_NoMatchingPattern_ShouldReturnEmpty()
    {
        var findings = _sut.Detect("Logging:LogLevel:Default", "Information", TestFile).ToList();

        findings.Should().BeEmpty();
    }

    [Fact]
    public void GetPatterns_ShouldReturnAllRegisteredPatterns()
    {
        var patterns = PatternDetector.GetPatterns();

        patterns.Should().NotBeEmpty();
        patterns.Should().Contain(p => p.Name == "Azure AD Client Secret");
        patterns.Should().Contain(p => p.Name == "AWS Access Key");
        patterns.Should().Contain(p => p.Name == "JWT Signing Key");
        patterns.Should().Contain(p => p.Name == "SendGrid Key");
        patterns.Should().Contain(p => p.Name == "Stripe Secret Key");
        patterns.Should().Contain(p => p.Name == "Generic Secret Key");
    }
}
