using FluentAssertions;
using SecretsScan.Detection;
using SecretsScan.Models;
using Xunit;

namespace SecretsScan.Tests.Detection;

public class EntropyDetectorTests
{
    private readonly EntropyDetector _sut = new();
    private const string TestFile = "appsettings.json";

    // -------------------------------------------------------
    // High entropy strings - should detect
    // -------------------------------------------------------

    [Fact]
    public void Detect_HighEntropyBase64String_ShouldDetect()
    {
        // A mixed-case alphanumeric string with high entropy (>4.5 bits) and length > 16
        var value = "xK9mQ2pR7vB4wZ8nJ5fT3sY6hL1gU0cD";

        var findings = _sut.Detect("Config:SomeKey", value, TestFile).ToList();

        findings.Should().ContainSingle();
        findings.First().PatternName.Should().Be("High Entropy String");
        findings.First().Severity.Should().Be(Severity.Info);
    }

    [Fact]
    public void Detect_HighEntropyRandomString_ShouldDetect()
    {
        // Random-looking string with high entropy
        var value = "a3Bf9xK2mP7qR5wZ8nJ4vL6";

        var findings = _sut.Detect("Config:AnotherKey", value, TestFile).ToList();

        findings.Should().ContainSingle();
        findings.First().PatternName.Should().Be("High Entropy String");
    }

    [Fact]
    public void Detect_HighEntropyHexString_ShouldDetect()
    {
        // Mixed-case alphanumeric string with high character diversity
        var value = "a1B2c3D4e5F6g7H8i9J0kLmNoPqRsTuVw";

        var findings = _sut.Detect("Config:HexKey", value, TestFile).ToList();

        findings.Should().ContainSingle();
        findings.First().PatternName.Should().Be("High Entropy String");
    }

    // -------------------------------------------------------
    // Low entropy strings - should NOT detect
    // -------------------------------------------------------

    [Fact]
    public void Detect_LowEntropyRepeatedChars_ShouldNotDetect()
    {
        var value = "aaaaaaaaaaaaaaaaaaa";

        var findings = _sut.Detect("Config:Key", value, TestFile).ToList();

        findings.Should().BeEmpty();
    }

    [Fact]
    public void Detect_LowEntropyRepeatedPattern_ShouldNotDetect()
    {
        var value = "abcabcabcabcabcabcabc";

        var findings = _sut.Detect("Config:Key", value, TestFile).ToList();

        findings.Should().BeEmpty();
    }

    // -------------------------------------------------------
    // URLs - should be skipped
    // -------------------------------------------------------

    [Fact]
    public void Detect_HttpsUrl_ShouldNotDetect()
    {
        var value = "https://example.com/very/long/path/here";

        var findings = _sut.Detect("Config:Endpoint", value, TestFile).ToList();

        findings.Should().BeEmpty();
    }

    [Fact]
    public void Detect_HttpUrl_ShouldNotDetect()
    {
        var value = "http://api.example.com/v2/resource/12345";

        var findings = _sut.Detect("Config:ApiUrl", value, TestFile).ToList();

        findings.Should().BeEmpty();
    }

    // -------------------------------------------------------
    // Short strings - should NOT detect
    // -------------------------------------------------------

    [Fact]
    public void Detect_ShortString_ShouldNotDetect()
    {
        var value = "abc123";

        var findings = _sut.Detect("Config:Key", value, TestFile).ToList();

        findings.Should().BeEmpty();
    }

    [Fact]
    public void Detect_ExactlyLength16_ShouldNotDetect()
    {
        var value = "1234567890abcdef"; // exactly 16 characters

        var findings = _sut.Detect("Config:Key", value, TestFile).ToList();

        findings.Should().BeEmpty();
    }

    // -------------------------------------------------------
    // Placeholder values - should NOT detect
    // -------------------------------------------------------

    [Fact]
    public void Detect_PlaceholderEnvVar_ShouldNotDetect()
    {
        var value = "${SOME_VERY_LONG_ENV_VARIABLE_NAME}";

        var findings = _sut.Detect("Config:Key", value, TestFile).ToList();

        findings.Should().BeEmpty();
    }

    [Fact]
    public void Detect_PlaceholderChangeme_ShouldNotDetect()
    {
        // Even if this somehow exceeds 16 chars
        var value = "CHANGE_ME_CHANGE_ME";

        var findings = _sut.Detect("Config:Key", value, TestFile).ToList();

        findings.Should().BeEmpty();
    }

    // -------------------------------------------------------
    // Empty and null values - should NOT detect
    // -------------------------------------------------------

    [Fact]
    public void Detect_EmptyString_ShouldNotDetect()
    {
        var findings = _sut.Detect("Config:Key", "", TestFile).ToList();

        findings.Should().BeEmpty();
    }

    // -------------------------------------------------------
    // File paths - should be skipped
    // -------------------------------------------------------

    [Fact]
    public void Detect_UnixFilePath_ShouldNotDetect()
    {
        var value = "/usr/local/bin/some-long-program-name";

        var findings = _sut.Detect("Config:Path", value, TestFile).ToList();

        findings.Should().BeEmpty();
    }

    [Fact]
    public void Detect_WindowsFilePath_ShouldNotDetect()
    {
        var value = @"C:\Program Files\SomeApp\config.json";

        var findings = _sut.Detect("Config:Path", value, TestFile).ToList();

        findings.Should().BeEmpty();
    }

    // -------------------------------------------------------
    // Values with spaces - should be skipped
    // -------------------------------------------------------

    [Fact]
    public void Detect_ValueWithSpaces_ShouldNotDetect()
    {
        var value = "this is a sentence with enough words to be long";

        var findings = _sut.Detect("Config:Description", value, TestFile).ToList();

        findings.Should().BeEmpty();
    }

    // -------------------------------------------------------
    // Masking and metadata
    // -------------------------------------------------------

    [Fact]
    public void Detect_HighEntropy_ShouldMaskValue()
    {
        var value = "a3Bf9xK2mP7qR5wZ8nJ4vL6";

        var findings = _sut.Detect("Config:Key", value, TestFile).ToList();

        var finding = findings.First();
        finding.Value.Should().Be("a3Bf***");
        finding.Value.Should().NotContain(value);
    }

    [Fact]
    public void Detect_HighEntropy_ShouldIncludeEntropyInDescription()
    {
        var value = "a3Bf9xK2mP7qR5wZ8nJ4vL6";

        var findings = _sut.Detect("Config:Key", value, TestFile).ToList();

        findings.First().Description.Should().Contain("Shannon entropy");
        findings.First().Description.Should().Contain("bits");
    }

    // -------------------------------------------------------
    // CalculateShannonEntropy direct tests
    // -------------------------------------------------------

    [Fact]
    public void CalculateShannonEntropy_EmptyString_ShouldReturnZero()
    {
        EntropyDetector.CalculateShannonEntropy("").Should().Be(0.0);
    }

    [Fact]
    public void CalculateShannonEntropy_SingleRepeatedChar_ShouldReturnZero()
    {
        EntropyDetector.CalculateShannonEntropy("aaaaaaa").Should().Be(0.0);
    }

    [Fact]
    public void CalculateShannonEntropy_TwoEqualChars_ShouldReturnOne()
    {
        // "ab" has 2 distinct chars, each appearing once => entropy = 1.0
        EntropyDetector.CalculateShannonEntropy("ab").Should().BeApproximately(1.0, 0.01);
    }

    [Fact]
    public void CalculateShannonEntropy_HighEntropyString_ShouldExceedThreshold()
    {
        var entropy = EntropyDetector.CalculateShannonEntropy("a3Bf9xK2mP7qR5wZ8nJ4vL6");

        entropy.Should().BeGreaterThan(4.5);
    }

    [Fact]
    public void CalculateShannonEntropy_LowEntropyRepeatedPattern_ShouldBeLow()
    {
        var entropy = EntropyDetector.CalculateShannonEntropy("aaaaaaaaaaaaaaaaaaa");

        entropy.Should().BeLessThan(4.5);
    }

    [Fact]
    public void CalculateShannonEntropy_NullString_ShouldReturnZero()
    {
        EntropyDetector.CalculateShannonEntropy(null!).Should().Be(0.0);
    }
}
