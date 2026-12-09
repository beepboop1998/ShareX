using ShareX.OCR;
using ShareX.Tools;
using SkiaSharp;
using System.Text.RegularExpressions;

namespace ShareX.Tools.Tests;

// Draws a fake screenshot, runs the same OCR + censor steps as SensitiveDataCensor.Censor, then reads the result again.
// Needs the OCR models of a published build: set SHAREX_MODELS to its Models folder. Skipped when it is not set.
public class CensorEndToEndTests
{
    private static readonly string[] Lines =
    [
        "Camera 1   192.168.10.42",
        "Recorder   10.0.0.5:8080",
        "Gateway    172.16.4.1/24",
        "IPv6       2001:db8:85a3::8a2e:370:7334",
        "Contact    user@example.com",
        "Localhost  127.0.0.1",
        "MAC        AC:CC:8E:12:34:56",
        "Serial     ACCC8E123456"
    ];

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void KeepLastNumber_NoFullAddressSurvives(bool dark)
    {
        string? models = Environment.GetEnvironmentVariable("SHAREX_MODELS");
        if (string.IsNullOrEmpty(models)) return;

        using SKBitmap bitmap = new(900, 540);
        using (SKCanvas canvas = new(bitmap))
        {
            canvas.Clear(dark ? new SKColor(30, 30, 30) : SKColors.White);
            using SKFont font = new(SKTypeface.FromFamilyName("Segoe UI"), 28);
            using SKPaint paint = new() { Color = dark ? SKColors.White : SKColors.Black, IsAntialias = true };
            for (int i = 0; i < Lines.Length; i++) canvas.DrawText(Lines[i], 30, 60 + i * 60, font, paint);
        }

        using PaddleOCREngine engine = new(models);
        SensitiveDataOptions options = new();
        SensitiveDataDetector detector = new(options);
        OCRResult before = engine.Recognize(bitmap, SensitiveDataCensor.MinScore);
        IReadOnlyList<SensitiveDataArea> areas = SensitiveDataCensor.FindAreas(before, detector);
        SensitiveDataCensor.Apply(bitmap, areas, options.CensorMethod);

        string? output = Environment.GetEnvironmentVariable("SHAREX_TEST_OUT");
        if (!string.IsNullOrEmpty(output))
        {
            using SKData data = bitmap.Encode(SKEncodedImageFormat.Png, 100);
            File.WriteAllBytes(Path.Combine(output, dark ? "censored-dark.png" : "censored-light.png"), data.ToArray());
        }

        string after = engine.Recognize(bitmap, 0.1f).GetText();

        Assert.True(areas.Count(area => area.Type == SensitiveDataType.IPAddress) >= 4, "areas: " + areas.Count + "\n" + after);
        Assert.DoesNotContain("192.168", after);
        Assert.DoesNotContain("10.0.0", after);
        Assert.DoesNotContain("172.16", after);
        Assert.DoesNotContain("2001", after);
        Assert.DoesNotContain("example.com", after);
        Assert.DoesNotMatch(new Regex(@"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?<!127\.0\.0\.1)"), after);
        Assert.Contains("42", after);
        Assert.Contains("8080", after);
        Assert.Contains("127.0.0.1", after);
        Assert.True(areas.Count(area => area.Type == SensitiveDataType.MACAddress) >= 2, "Read before censoring:\n" + before.GetText() + "\nRead after:\n" + after);
        Assert.DoesNotContain("AC:CC", after);
        Assert.DoesNotContain("ACCC8E", after);
        Assert.DoesNotContain("8E:12", after);
        Assert.DoesNotContain("8E12", after);
        Assert.Contains("34:56", after);
        Assert.Contains("3456", after);
    }
}
