using ShareX.Tools;

namespace ShareX.Tools.Tests;

public class IPMaskingTests
{
    private static List<string> Covered(string text, SensitiveDataIPMasking masking)
    {
        SensitiveDataOptions options = new()
        {
            CensorPasswords = false,
            CensorAPIKeys = false,
            CensorEmailAddresses = false,
            CensorCreditCardNumbers = false,
            CensorCPF = false,
            CensorCNPJ = false,
            CensorPhoneNumbers = false,
            CensorIPAddresses = true,
            IPMasking = masking
        };

        return new SensitiveDataDetector(options).Find(text).Select(match => text.Substring(match.Index, match.Length)).ToList();
    }

    [Theory]
    [InlineData("Cam 192.168.10.42 ok", "192.168.10.")]
    [InlineData("192.168.10.42:8080", "192.168.10.")]
    [InlineData("10.0.0.5/24", "10.0.0.")]
    [InlineData("ver 1.2.3.4", "1.2.3.")]
    [InlineData("192.l68.1O.42", "192.l68.1O.")]
    public void KeepLastNumber_CoversFirstThreeNumbers(string text, string covered)
    {
        Assert.Equal([covered], Covered(text, SensitiveDataIPMasking.KeepLastNumber));
    }

    [Fact]
    public void Full_CoversWholeAddress()
    {
        Assert.Equal(["192.168.10.42"], Covered("Cam 192.168.10.42 ok", SensitiveDataIPMasking.Full));
    }

    [Fact]
    public void KeepLastNumber_IPv6StillFullyCovered()
    {
        Assert.Equal(["2001:db8::1"], Covered("addr 2001:db8::1 end", SensitiveDataIPMasking.KeepLastNumber));
    }

    [Fact]
    public void KeepLastNumber_LoopbackLeftAlone()
    {
        Assert.Empty(Covered("127.0.0.1", SensitiveDataIPMasking.KeepLastNumber));
    }

    [Fact]
    public void KeepLastNumber_TwoAddresses_TwoMatches()
    {
        Assert.Equal(["10.0.0.", "10.0.0."], Covered("10.0.0.1 10.0.0.2", SensitiveDataIPMasking.KeepLastNumber));
    }

    [Fact]
    public void DefaultIsKeepLastNumber()
    {
        Assert.Equal(SensitiveDataIPMasking.KeepLastNumber, new SensitiveDataOptions().IPMasking);
    }

    [Fact]
    public void KeepLastNumber_MatchSaysNextTextIsKept()
    {
        SensitiveDataOptions options = new() { IPMasking = SensitiveDataIPMasking.KeepLastNumber };
        Assert.All(new SensitiveDataDetector(options).Find("a 10.0.0.5 b 192.168.1.20"), match => Assert.True(match.KeepsNext));
    }

    [Fact]
    public void Full_MatchDoesNotKeepNextText()
    {
        SensitiveDataOptions options = new() { IPMasking = SensitiveDataIPMasking.Full };
        Assert.All(new SensitiveDataDetector(options).Find("a 10.0.0.5 b"), match => Assert.False(match.KeepsNext));
    }

    // Review findings: inputs where the whole address used to stay readable.
    [Theory]
    [InlineData("192.168.l.1", "192.168.l.")]
    [InlineData("192.168.I.I", "192.168.I.")]
    [InlineData("10.O.O.5", "10.O.O.")]
    [InlineData("192.168.1.l", "192.168.1.")]
    [InlineData("192.168.1O.O", "192.168.1O.")]
    [InlineData("192.168.10.S", "192.168.10.")]
    [InlineData("IP 192.168.10.42.8080 > x", "192.168.10.")]
    [InlineData("192.168.001.100", "192.168.001.")]
    [InlineData("Port 8192.168.10.42", "192.168.10.")]
    [InlineData("Cam1192.168.10.42", "192.168.10.")]
    [InlineData("192,168.10.42", "192,168.10.")]
    [InlineData("192.168. 10.42", "192.168. 10.")]
    public void KeepLastNumber_MisreadOrOddlyWrittenAddressIsStillMasked(string text, string covered)
    {
        Assert.Equal([covered], Covered(text, SensitiveDataIPMasking.KeepLastNumber));
    }

    [Theory]
    [InlineData("192.168.l.1")]
    [InlineData("10.O.O.5")]
    [InlineData("192.168.001.100")]
    public void Full_MisreadAddressIsWhollyCovered(string text)
    {
        Assert.Equal([text], Covered(text, SensitiveDataIPMasking.Full));
    }

    [Theory]
    [InlineData("size 1,024,000,000 bytes")]
    [InlineData("1. 2. 3. 4")]
    [InlineData("255.255.255.0")]
    public void NotAnAddress_LeftAlone(string text)
    {
        Assert.Empty(Covered(text, SensitiveDataIPMasking.KeepLastNumber));
    }

    [Theory]
    [InlineData("fe80::1", "fe80::1")]
    [InlineData("gw fe80::1%eth0", "fe80::1")]
    [InlineData("2OO1:db8::l", "2OO1:db8::l")]
    [InlineData("2001:db8:85a3::8a2e:37O:7334", "2001:db8:85a3::8a2e:37O:7334")]
    public void IPv6_ShortOrMisreadIsWhollyCovered(string text, string covered)
    {
        Assert.Equal([covered], Covered(text, SensitiveDataIPMasking.KeepLastNumber));
    }

    [Theory]
    [InlineData("std::vector")]
    [InlineData("a::b")]
    [InlineData("12:30:45")]
    public void IPv6_CodeAndTimesLeftAlone(string text)
    {
        Assert.Empty(Covered(text, SensitiveDataIPMasking.KeepLastNumber));
    }

    [Fact]
    public void URLPassword_DoesNotKeepNextText()
    {
        SensitiveDataOptions options = new() { CensorIPAddresses = false };
        Assert.All(new SensitiveDataDetector(options).Find("ftp://admin:secret@host/"), match => Assert.False(match.KeepsNext));
    }

    [Fact]
    public void CustomPattern_DoesNotKeepNextText()
    {
        SensitiveDataOptions options = new() { CensorIPAddresses = false, CustomPatterns = ["client: (?<censor>[a-z]+) end"] };
        IReadOnlyList<SensitiveDataMatch> matches = new SensitiveDataDetector(options).Find("client: acme end");
        Assert.Single(matches);
        Assert.False(matches[0].KeepsNext);
    }
}
