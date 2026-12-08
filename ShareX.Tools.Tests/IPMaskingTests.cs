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
}
