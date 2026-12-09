using ShareX.Tools;

namespace ShareX.Tools.Tests;

public class MACMaskingTests
{
    private static SensitiveDataOptions Options(SensitiveDataMACMasking masking, bool enabled = true)
    {
        return new SensitiveDataOptions
        {
            CensorPasswords = false,
            CensorAPIKeys = false,
            CensorIPAddresses = false,
            CensorEmailAddresses = false,
            CensorCreditCardNumbers = false,
            CensorCPF = false,
            CensorCNPJ = false,
            CensorPhoneNumbers = false,
            CensorMACAddresses = enabled,
            MACMasking = masking
        };
    }

    private static List<string> Covered(string text, SensitiveDataOptions options)
    {
        return new SensitiveDataDetector(options).Find(text).Select(match => text.Substring(match.Index, match.Length)).ToList();
    }

    [Theory]
    [InlineData("MAC AC:CC:8E:12:34:56 ok", "AC:CC:8E:12:")]
    [InlineData("ac-cc-8e-12-34-56", "ac-cc-8e-12-")]
    [InlineData("accc.8e12.3456", "accc.8e12.")]
    [InlineData("Serial ACCC8E123456", "ACCC8E12")]
    [InlineData("(AC:CC:8E:12:34:56)", "AC:CC:8E:12:")]
    [InlineData("MAC=AC:CC:8E:12:34:56,", "AC:CC:8E:12:")]
    [InlineData("AC:CC:8E:l2:34:S6", "AC:CC:8E:l2:")]
    [InlineData("ACCC8EI23456", "ACCC8EI2")]
    // OCR often drops the space between a label and the value.
    [InlineData("MACAC:CC:8E:12:34:56", "AC:CC:8E:12:")]
    [InlineData("MAC:AC:CC:8E:12:34:56", "AC:CC:8E:12:")]
    [InlineData("SerialACCC8E123456", "ACCC8E12")]
    [InlineData("MACaccc.8e12.3456", "accc.8e12.")]
    public void KeepLast4_CoversAllButLastFour(string text, string covered)
    {
        Assert.Equal([covered], Covered(text, Options(SensitiveDataMACMasking.KeepLast4)));
    }

    [Theory]
    [InlineData("AC:CC:8E:12:34:56")]
    [InlineData("ac-cc-8e-12-34-56")]
    [InlineData("accc.8e12.3456")]
    [InlineData("ACCC8E123456")]
    public void Full_CoversWholeAddress(string text)
    {
        Assert.Equal([text], Covered(text, Options(SensitiveDataMACMasking.Full)));
    }

    [Theory]
    [InlineData("classifiable")]
    [InlineData("deadbeefcafe")]
    [InlineData("da39a3ee5e6b4b0d3255bfef95601890afd80709")]
    [InlineData("FF:FF:FF:FF:FF:FF")]
    [InlineData("00:00:00:00:00:00")]
    [InlineData("AC:CC-8E:12-34:56")]
    [InlineData("12:30:45")]
    [InlineData("202612071530")]
    [InlineData("side.fade.safe")]
    public void NotAMAC_LeftAlone(string text)
    {
        Assert.Empty(Covered(text, Options(SensitiveDataMACMasking.KeepLast4)));
        Assert.Empty(Covered(text, Options(SensitiveDataMACMasking.Full)));
    }

    [Fact]
    public void KeepLast4_MatchKeepsNextText()
    {
        SensitiveDataMatch match = Assert.Single(new SensitiveDataDetector(Options(SensitiveDataMACMasking.KeepLast4)).Find("AC:CC:8E:12:34:56"));
        Assert.True(match.KeepsNext);
        Assert.Equal(SensitiveDataType.MACAddress, match.Type);
    }

    [Fact]
    public void Full_MatchDoesNotKeepNextText()
    {
        SensitiveDataMatch match = Assert.Single(new SensitiveDataDetector(Options(SensitiveDataMACMasking.Full)).Find("AC:CC:8E:12:34:56"));
        Assert.False(match.KeepsNext);
    }

    [Fact]
    public void Disabled_NothingCovered()
    {
        Assert.Empty(Covered("AC:CC:8E:12:34:56 ACCC8E123456", Options(SensitiveDataMACMasking.KeepLast4, enabled: false)));
    }

    [Fact]
    public void Defaults()
    {
        SensitiveDataOptions options = new();
        Assert.True(options.CensorMACAddresses);
        Assert.Equal(SensitiveDataMACMasking.KeepLast4, options.MACMasking);
    }

    [Fact]
    public void IPv6AndMACOnOneLine()
    {
        Assert.Equal(["fe80::1", "AC:CC:8E:12:"], Covered("fe80::1 AC:CC:8E:12:34:56", new SensitiveDataOptions()));
    }

    // Review findings. Whatever is glued to an address, the address itself must be found.
    [Theory]
    [InlineData("AC:CC:8E:12:34:56Axis", "AC:CC:8E:12:")]
    [InlineData("AC:CC:8E:12:34:56: online", "AC:CC:8E:12:")]
    [InlineData("AC:CC:8E:12:34:56-1", "AC:CC:8E:12:")]
    [InlineData("AC:CC:8E:12:34:56-ch1", "AC:CC:8E:12:")]
    [InlineData("AC-CC-8E-12-34-56-cam1", "AC-CC-8E-12-")]
    [InlineData("accc.8e12.3456.", "accc.8e12.")]
    [InlineData("accc.8e12.3456Gi0/1", "accc.8e12.")]
    [InlineData("ACCC8E123456Axis", "ACCC8E123")] // the "A" of the glued word can be part of it
    [InlineData("ACCC8E123456ms", "ACCC8E12")]
    [InlineData("ACCC8E123456ID", "ACCC8E12")]
    [InlineData("DeviceIDACCC8E123456", "DACCC8E12")]
    [InlineData("BaseACCC8E123456", "eACCC8E12")]
    [InlineData("Cam1ACCC8E123456", "1ACCC8E12")]
    // One separator misread, padded or dropped.
    [InlineData("AC:CC:8E:12;34:56", "AC:CC:8E:12;")]
    [InlineData("AC:CC:8E.12:34:56", "AC:CC:8E.12:")]
    [InlineData("AC:CC:8E:12 34:56", "AC:CC:8E:12 ")]
    [InlineData("AC:CC:8E: 12:34:56", "AC:CC:8E: 12:")]
    [InlineData("AC:CC8E:12:34:56", "AC:CC8E:12:")]
    [InlineData("AC:CC:8E:12:3456", "AC:CC:8E:12:")]
    [InlineData("AC-CC-8E-12-34–56", "AC-CC-8E-12-")]
    [InlineData("accc.8e12,3456", "accc.8e12,")]
    [InlineData("accc.8e12 3456", "accc.8e12 ")]
    // A character read as a letter that is not hex.
    [InlineData("AC:CC:8E:12:34:5G", "AC:CC:8E:12:")]
    [InlineData("AG:GC:8E:12:34:56", "AG:GC:8E:12:")]
    [InlineData("AC:CC:8E:i2:34:56", "AC:CC:8E:i2:")]
    [InlineData("accc.8e12.345G", "accc.8e12.")]
    [InlineData("ACCC8E12345G", "ACCC8E12")]
    [InlineData("ACCCQE123456", "ACCCQE12")]
    // A label next to the address is not part of it.
    [InlineData("ID AC:CC:8E:12:34:56", "AC:CC:8E:12:")]
    [InlineData("MAC AC:CC:8E:12:34:56 up", "AC:CC:8E:12:")]
    public void KeepLast4_ReviewCases(string text, string covered)
    {
        Assert.Equal([covered], Covered(text, Options(SensitiveDataMACMasking.KeepLast4)));
    }

    [Theory]
    [InlineData("AC:CC:8E:12:34:56-AC:CC:8E:12:34:57")]
    [InlineData("ACCC8E123456ACCC8E123457")]
    [InlineData("AC-CC-8E-FF-FE-12-34-56")]
    [InlineData("AC:CC:8E:12:34:56 AB:CD:EF:01:02:03")]
    public void Full_SeveralOrLongerAddresses_NothingOfThemIsLeft(string text)
    {
        List<string> covered = Covered(text, Options(SensitiveDataMACMasking.Full));
        Assert.Equal(text.Count(char.IsAsciiLetterOrDigit), covered.Sum(part => part.Count(char.IsAsciiLetterOrDigit)));
    }

    [Theory]
    [InlineData("00:00:00:00:12:34", "00:00:00:00:")]
    [InlineData("FF:FF:FF:FF:12:34", "FF:FF:FF:FF:")]
    [InlineData("ffff.ffff.1a34", "ffff.ffff.")]
    public void KeepLast4_OnlyAWhollyUnsetOrBroadcastAddressIsLeftAlone(string text, string covered)
    {
        Assert.Equal([covered], Covered(text, Options(SensitiveDataMACMasking.KeepLast4)));
    }

    [Theory]
    [InlineData("docs.site.2024")]
    [InlineData("2026-12-08 15:30:45")]
    [InlineData("10.0.26100.1234")]
    [InlineData("#FF00AA")]
    [InlineData("Password1234")]
    [InlineData("0123456789abcdef")]
    public void MoreThingsThatAreNotAMAC(string text)
    {
        Assert.Empty(Covered(text, Options(SensitiveDataMACMasking.KeepLast4)));
    }
}
