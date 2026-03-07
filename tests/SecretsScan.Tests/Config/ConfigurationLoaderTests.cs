using FluentAssertions;
using SecretsScan.Config;
using Xunit;

namespace SecretsScan.Tests.Config;

public class ConfigurationLoaderTests
{
    private readonly ConfigurationLoader _sut = new();

    private static string GetTestDataPath()
    {
        // Navigate from the test binary output directory to the TestData folder.
        // The .csproj copies TestData/** to the output directory.
        var assemblyDir = AppContext.BaseDirectory;
        var testDataPath = Path.Combine(assemblyDir, "TestData");

        if (Directory.Exists(testDataPath))
        {
            return testDataPath;
        }

        // Fallback: walk up from assembly dir to find the tests project root
        var dir = new DirectoryInfo(assemblyDir);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "tests", "SecretsScan.Tests", "TestData");
            if (Directory.Exists(candidate))
            {
                return candidate;
            }

            candidate = Path.Combine(dir.FullName, "TestData");
            if (Directory.Exists(candidate))
            {
                return candidate;
            }

            dir = dir.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate TestData directory.");
    }

    // -------------------------------------------------------
    // Loading base appsettings.json
    // -------------------------------------------------------

    [Fact]
    public void LoadConfiguration_BaseAppsettings_ShouldContainConnectionStrings()
    {
        var testDataPath = GetTestDataPath();

        var config = _sut.LoadConfiguration(testDataPath);

        config.Should().ContainKey("ConnectionStrings:DefaultConnection");
        config.Should().ContainKey("ConnectionStrings:SafeConnection");
        config.Should().ContainKey("ConnectionStrings:RedisConnection");
    }

    [Fact]
    public void LoadConfiguration_BaseAppsettings_ShouldContainAzureAdSettings()
    {
        var testDataPath = GetTestDataPath();

        var config = _sut.LoadConfiguration(testDataPath);

        config.Should().ContainKey("AzureAd:Instance");
        config.Should().ContainKey("AzureAd:TenantId");
        config.Should().ContainKey("AzureAd:ClientId");
        config.Should().ContainKey("AzureAd:ClientSecret");
    }

    [Fact]
    public void LoadConfiguration_BaseAppsettings_ShouldContainNestedKeys()
    {
        var testDataPath = GetTestDataPath();

        var config = _sut.LoadConfiguration(testDataPath);

        config.Should().ContainKey("Logging:LogLevel:Default");
        config.Should().ContainKey("Jwt:Key");
        config.Should().ContainKey("Jwt:Issuer");
        config.Should().ContainKey("AllowedHosts");
    }

    [Fact]
    public void LoadConfiguration_BaseAppsettings_ShouldHaveCorrectValues()
    {
        var testDataPath = GetTestDataPath();

        var config = _sut.LoadConfiguration(testDataPath);

        config["AzureAd:ClientSecret"].Value.Should().Be("my-super-secret-client-secret-value");
        config["Jwt:Key"].Value.Should().Be("ThisIsAVeryLongSecretKeyForJwtSigning123!");
        config["AllowedHosts"].Value.Should().Be("*");
    }

    // -------------------------------------------------------
    // Production environment overrides
    // -------------------------------------------------------

    [Fact]
    public void LoadConfiguration_Production_ShouldOverrideConnectionString()
    {
        var testDataPath = GetTestDataPath();

        var config = _sut.LoadConfiguration(testDataPath, "Production");

        config["ConnectionStrings:DefaultConnection"].Value
            .Should().Contain("prod-server")
            .And.Contain("Pr0dP@ssw0rd!");
    }

    [Fact]
    public void LoadConfiguration_Production_ShouldOverrideLoggingLevel()
    {
        var testDataPath = GetTestDataPath();

        var config = _sut.LoadConfiguration(testDataPath, "Production");

        config["Logging:LogLevel:Default"].Value.Should().Be("Warning");
    }

    [Fact]
    public void LoadConfiguration_Production_ShouldPreserveNonOverriddenBaseValues()
    {
        var testDataPath = GetTestDataPath();

        var config = _sut.LoadConfiguration(testDataPath, "Production");

        // These keys exist only in base appsettings.json, not in Production
        config.Should().ContainKey("AzureAd:ClientSecret");
        config["AzureAd:ClientSecret"].Value.Should().Be("my-super-secret-client-secret-value");

        config.Should().ContainKey("Jwt:Key");
        config["Jwt:Key"].Value.Should().Be("ThisIsAVeryLongSecretKeyForJwtSigning123!");

        config.Should().ContainKey("AzureStorage:ConnectionString");
        config.Should().ContainKey("AllowedHosts");
    }

    [Fact]
    public void LoadConfiguration_Production_OverriddenKeys_ShouldHaveProductionSourceFile()
    {
        var testDataPath = GetTestDataPath();

        var config = _sut.LoadConfiguration(testDataPath, "Production");

        config["ConnectionStrings:DefaultConnection"].SourceFile
            .Should().Contain("appsettings.Production.json");
        config["Logging:LogLevel:Default"].SourceFile
            .Should().Contain("appsettings.Production.json");
    }

    // -------------------------------------------------------
    // Development environment overrides
    // -------------------------------------------------------

    [Fact]
    public void LoadConfiguration_Development_ShouldOverrideConnectionString()
    {
        var testDataPath = GetTestDataPath();

        var config = _sut.LoadConfiguration(testDataPath, "Development");

        config["ConnectionStrings:DefaultConnection"].Value
            .Should().Contain("DevDb")
            .And.Contain("DevPass123!");
    }

    [Fact]
    public void LoadConfiguration_Development_ShouldOverrideLoggingLevel()
    {
        var testDataPath = GetTestDataPath();

        var config = _sut.LoadConfiguration(testDataPath, "Development");

        config["Logging:LogLevel:Default"].Value.Should().Be("Debug");
    }

    [Fact]
    public void LoadConfiguration_Development_ShouldPreserveBaseValues()
    {
        var testDataPath = GetTestDataPath();

        var config = _sut.LoadConfiguration(testDataPath, "Development");

        // RedisConnection is only in base, not in Development
        config.Should().ContainKey("ConnectionStrings:RedisConnection");
        config.Should().ContainKey("AzureAd:ClientSecret");
        config.Should().ContainKey("Jwt:Key");
    }

    [Fact]
    public void LoadConfiguration_Development_OverriddenKeys_ShouldHaveDevelopmentSourceFile()
    {
        var testDataPath = GetTestDataPath();

        var config = _sut.LoadConfiguration(testDataPath, "Development");

        config["ConnectionStrings:DefaultConnection"].SourceFile
            .Should().Contain("appsettings.Development.json");
    }

    // -------------------------------------------------------
    // SourceFile tracking
    // -------------------------------------------------------

    [Fact]
    public void LoadConfiguration_BaseOnly_SourceFile_ShouldPointToBaseFile()
    {
        var testDataPath = GetTestDataPath();

        // Use an environment that doesn't have an override file
        var config = _sut.LoadConfiguration(testDataPath, "Staging");

        config["AzureAd:ClientSecret"].SourceFile.Should().Contain("appsettings.json");
        config["AzureAd:ClientSecret"].SourceFile.Should().NotContain("Staging");
    }

    [Fact]
    public void LoadConfiguration_NonOverriddenKey_ShouldRetainBaseSourceFile()
    {
        var testDataPath = GetTestDataPath();

        var config = _sut.LoadConfiguration(testDataPath, "Production");

        // SafeSettings:ApiKey only exists in base
        config["SafeSettings:ApiKey"].SourceFile.Should().Contain("appsettings.json");
        config["SafeSettings:ApiKey"].SourceFile.Should().NotContain("Production");
    }

    // -------------------------------------------------------
    // Non-existent environment file
    // -------------------------------------------------------

    [Fact]
    public void LoadConfiguration_NonExistentEnvironment_ShouldReturnBaseOnly()
    {
        var testDataPath = GetTestDataPath();

        var config = _sut.LoadConfiguration(testDataPath, "NonExistent");

        config.Should().NotBeEmpty();
        config.Should().ContainKey("ConnectionStrings:DefaultConnection");
        config["ConnectionStrings:DefaultConnection"].Value.Should().Contain("SuperSecret123!");
    }

    // -------------------------------------------------------
    // Temporary directory tests (isolated)
    // -------------------------------------------------------

    [Fact]
    public void LoadConfiguration_EmptyDirectory_ShouldReturnEmptyDictionary()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        Directory.CreateDirectory(tempDir);

        try
        {
            var config = _sut.LoadConfiguration(tempDir);

            config.Should().BeEmpty();
        }
        finally
        {
            Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void LoadConfiguration_TempDirectory_WithSimpleJson_ShouldFlattenCorrectly()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        Directory.CreateDirectory(tempDir);

        try
        {
            File.WriteAllText(Path.Combine(tempDir, "appsettings.json"), """
            {
                "Section": {
                    "Key1": "Value1",
                    "Nested": {
                        "Key2": "Value2"
                    }
                }
            }
            """);

            var config = _sut.LoadConfiguration(tempDir);

            config.Should().ContainKey("Section:Key1");
            config["Section:Key1"].Value.Should().Be("Value1");
            config.Should().ContainKey("Section:Nested:Key2");
            config["Section:Nested:Key2"].Value.Should().Be("Value2");
        }
        finally
        {
            Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void LoadConfiguration_TempDirectory_EnvironmentOverridesBase()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        Directory.CreateDirectory(tempDir);

        try
        {
            File.WriteAllText(Path.Combine(tempDir, "appsettings.json"), """
            {
                "Key1": "BaseValue",
                "Key2": "BaseOnly"
            }
            """);

            File.WriteAllText(Path.Combine(tempDir, "appsettings.Test.json"), """
            {
                "Key1": "OverriddenValue"
            }
            """);

            var config = _sut.LoadConfiguration(tempDir, "Test");

            config["Key1"].Value.Should().Be("OverriddenValue");
            config["Key1"].SourceFile.Should().Contain("appsettings.Test.json");
            config["Key2"].Value.Should().Be("BaseOnly");
            config["Key2"].SourceFile.Should().Contain("appsettings.json");
        }
        finally
        {
            Directory.Delete(tempDir, true);
        }
    }

    // -------------------------------------------------------
    // Case-insensitive key lookup
    // -------------------------------------------------------

    [Fact]
    public void LoadConfiguration_Keys_ShouldBeCaseInsensitive()
    {
        var testDataPath = GetTestDataPath();

        var config = _sut.LoadConfiguration(testDataPath);

        // The dictionary uses OrdinalIgnoreCase comparer
        config.Should().ContainKey("connectionstrings:defaultconnection");
        config.Should().ContainKey("CONNECTIONSTRINGS:DEFAULTCONNECTION");
        config.Should().ContainKey("ConnectionStrings:DefaultConnection");
    }

    // -------------------------------------------------------
    // Boolean and non-string values
    // -------------------------------------------------------

    [Fact]
    public void LoadConfiguration_SafeSettings_ShouldContainPlaceholderValues()
    {
        var testDataPath = GetTestDataPath();

        var config = _sut.LoadConfiguration(testDataPath);

        config["SafeSettings:ApiKey"].Value.Should().Be("${API_KEY_FROM_ENV}");
        config["SafeSettings:Secret"].Value.Should().Contain("@Microsoft.KeyVault");
        config["SafeSettings:Password"].Value.Should().Be("CHANGE_ME");
    }
}
