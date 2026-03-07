using FluentAssertions;
using SecretsScan.Detection;
using SecretsScan.Models;
using Xunit;

namespace SecretsScan.Tests.Detection;

public class ConnectionStringDetectorTests
{
    private readonly ConnectionStringDetector _sut = new();
    private const string TestFile = "appsettings.json";

    // -------------------------------------------------------
    // SQL Connection String with Password
    // -------------------------------------------------------

    [Fact]
    public void Detect_SqlConnectionString_WithPassword_ShouldDetectAsCritical()
    {
        var connStr = "Server=localhost;Database=MyDb;User Id=sa;Password=SuperSecret123!;";

        var findings = _sut.Detect("ConnectionStrings:DefaultConnection", connStr, TestFile).ToList();

        findings.Should().ContainSingle(f => f.PatternName == "Connection String Password");
        findings.First().Severity.Should().Be(Severity.Critical);
    }

    [Fact]
    public void Detect_SqlConnectionString_WithPwd_ShouldDetectAsCritical()
    {
        var connStr = "Server=prod-server;Database=ProdDb;User Id=admin;Pwd=Pr0dP@ssw0rd!;";

        var findings = _sut.Detect("ConnectionStrings:Default", connStr, TestFile).ToList();

        findings.Should().ContainSingle(f => f.PatternName == "Connection String Password");
        findings.First().Severity.Should().Be(Severity.Critical);
    }

    [Fact]
    public void Detect_SqlConnectionString_WithPassword_ShouldMaskValue()
    {
        var connStr = "Server=localhost;Database=MyDb;User Id=sa;Password=SuperSecret123!;";

        var findings = _sut.Detect("ConnectionStrings:Default", connStr, TestFile).ToList();

        var finding = findings.First();
        finding.Value.Should().Be("Supe***");
        finding.Value.Should().NotContain("SuperSecret123!");
    }

    // -------------------------------------------------------
    // Integrated Security - should NOT detect
    // -------------------------------------------------------

    [Fact]
    public void Detect_IntegratedSecurity_True_ShouldNotDetect()
    {
        var connStr = "Server=localhost;Database=MyDb;Integrated Security=true;";

        var findings = _sut.Detect("ConnectionStrings:SafeConnection", connStr, TestFile).ToList();

        findings.Should().BeEmpty();
    }

    [Fact]
    public void Detect_TrustedConnection_True_ShouldNotDetect()
    {
        var connStr = "Server=localhost;Database=MyDb;Trusted_Connection=true;";

        var findings = _sut.Detect("ConnectionStrings:SafeConnection", connStr, TestFile).ToList();

        findings.Should().BeEmpty();
    }

    // -------------------------------------------------------
    // Azure Storage AccountKey
    // -------------------------------------------------------

    [Fact]
    public void Detect_AzureStorage_WithAccountKey_ShouldDetect()
    {
        var connStr = "DefaultEndpointsProtocol=https;AccountName=myaccount;AccountKey=dGhpcyBpcyBhIGZha2UgYmFzZTY0IGtleSB0aGF0IGlzIGxvbmcgZW5vdWdoIHRvIG1hdGNoIHRoZSBwYXR0ZXJuAA==;EndpointSuffix=core.windows.net";

        var findings = _sut.Detect("AzureStorage:ConnectionString", connStr, TestFile).ToList();

        findings.Should().Contain(f => f.PatternName == "Azure Storage Account Key");
        findings.First(f => f.PatternName == "Azure Storage Account Key").Severity.Should().Be(Severity.Critical);
    }

    [Fact]
    public void Detect_AzureStorage_WithAccountKey_ShouldMaskValue()
    {
        var connStr = "DefaultEndpointsProtocol=https;AccountName=myaccount;AccountKey=dGhpcyBpcyBhIGZha2Uga2V5;EndpointSuffix=core.windows.net";

        var findings = _sut.Detect("AzureStorage:ConnectionString", connStr, TestFile).ToList();

        var finding = findings.First(f => f.PatternName == "Azure Storage Account Key");
        finding.Value.Should().StartWith("dGhp");
        finding.Value.Should().EndWith("***");
    }

    // -------------------------------------------------------
    // Connection string with no password
    // -------------------------------------------------------

    [Fact]
    public void Detect_ConnectionString_WithNoPassword_ShouldNotDetect()
    {
        var connStr = "Server=localhost;Database=MyDb;User Id=sa;";

        var findings = _sut.Detect("ConnectionStrings:Default", connStr, TestFile).ToList();

        findings.Should().BeEmpty();
    }

    [Fact]
    public void Detect_ConnectionString_WithOnlyServerAndDatabase_ShouldNotDetect()
    {
        var connStr = "Server=localhost;Database=MyDb;";

        var findings = _sut.Detect("ConnectionStrings:Default", connStr, TestFile).ToList();

        findings.Should().BeEmpty();
    }

    // -------------------------------------------------------
    // Not a connection string format
    // -------------------------------------------------------

    [Fact]
    public void Detect_NotAConnectionString_PlainValue_ShouldNotDetect()
    {
        var findings = _sut.Detect("SomeKey", "just-a-plain-value", TestFile).ToList();

        findings.Should().BeEmpty();
    }

    [Fact]
    public void Detect_NotAConnectionString_UrlValue_ShouldNotDetect()
    {
        var findings = _sut.Detect("SomeKey", "https://example.com/api/v1", TestFile).ToList();

        findings.Should().BeEmpty();
    }

    [Fact]
    public void Detect_NotAConnectionString_NoSemicolon_ShouldNotDetect()
    {
        var findings = _sut.Detect("SomeKey", "Key=Value", TestFile).ToList();

        findings.Should().BeEmpty();
    }

    [Fact]
    public void Detect_NotAConnectionString_NoEquals_ShouldNotDetect()
    {
        var findings = _sut.Detect("SomeKey", "some;random;values", TestFile).ToList();

        findings.Should().BeEmpty();
    }

    // -------------------------------------------------------
    // Password with placeholder should NOT detect
    // -------------------------------------------------------

    [Fact]
    public void Detect_ConnectionString_WithPlaceholderPassword_ShouldNotDetect()
    {
        var connStr = "Server=localhost;Database=MyDb;Password=${DB_PASSWORD};";

        var findings = _sut.Detect("ConnectionStrings:Default", connStr, TestFile).ToList();

        findings.Should().NotContain(f => f.PatternName == "Connection String Password");
    }

    [Fact]
    public void Detect_ConnectionString_WithChangeMePassword_ShouldNotDetect()
    {
        var connStr = "Server=localhost;Database=MyDb;Password=CHANGE_ME;";

        var findings = _sut.Detect("ConnectionStrings:Default", connStr, TestFile).ToList();

        findings.Should().NotContain(f => f.PatternName == "Connection String Password");
    }

    // -------------------------------------------------------
    // Both Password and AccountKey in same string
    // -------------------------------------------------------

    [Fact]
    public void Detect_ConnectionString_WithBothPasswordAndAccountKey_ShouldDetectBoth()
    {
        var connStr = "Server=myserver;Password=secret123;AccountKey=base64keyhere;SomeOther=value;";

        var findings = _sut.Detect("ConnectionStrings:Mixed", connStr, TestFile).ToList();

        findings.Should().Contain(f => f.PatternName == "Connection String Password");
        findings.Should().Contain(f => f.PatternName == "Azure Storage Account Key");
        findings.Count.Should().Be(2);
    }

    // -------------------------------------------------------
    // SourceFile and Hash
    // -------------------------------------------------------

    [Fact]
    public void Detect_ShouldSetSourceFileCorrectly()
    {
        var connStr = "Server=localhost;Database=MyDb;Password=MySecret;";

        var findings = _sut.Detect("ConnectionStrings:Default", connStr, "appsettings.Production.json").ToList();

        findings.First().SourceFile.Should().Be("appsettings.Production.json");
    }

    [Fact]
    public void Detect_ShouldComputeHashDeterministically()
    {
        var connStr1 = "Server=a;Database=b;Password=secret1;";
        var connStr2 = "Server=x;Database=y;Password=secret2;";

        var hash1 = _sut.Detect("ConnectionStrings:Db", connStr1, TestFile).First().Hash;
        var hash2 = _sut.Detect("ConnectionStrings:Db", connStr2, TestFile).First().Hash;

        // Hash is based on sourceFile + configKey + patternName, not the value
        hash1.Should().Be(hash2);
    }
}
