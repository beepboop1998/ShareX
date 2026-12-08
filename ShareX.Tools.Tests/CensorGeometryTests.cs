using ShareX.OCR;
using ShareX.Tools;
using SkiaSharp;

namespace ShareX.Tools.Tests;

// Where the cover lands, with a hand-made OCR result, so no OCR models are needed.
public class CensorGeometryTests
{
    private const string Text = "Cam 192.168.10.42";
    private const float CharWidth = 10;
    private const float Height = 20;

    private static SKRect Cover(SensitiveDataIPMasking masking)
    {
        float width = Text.Length * CharWidth;
        SKPoint[] box = [new(0, 0), new(width, 0), new(width, Height), new(0, Height)];
        OCRCharacterSpan[] characters = [.. Enumerable.Range(0, Text.Length).Select(i => new OCRCharacterSpan((float)i / Text.Length, (float)(i + 1) / Text.Length))];
        OCRResult result = new([new OCRTextRegion(box, Text, 1) { Characters = characters }]);
        SensitiveDataOptions options = new() { IPMasking = masking };
        IReadOnlyList<SensitiveDataArea> areas = SensitiveDataCensor.FindAreas(result, new SensitiveDataDetector(options));
        return Assert.Single(areas).Bounds;
    }

    [Fact]
    public void Full_PadsBothEnds()
    {
        SKRect cover = Cover(SensitiveDataIPMasking.Full);
        Assert.Equal(40 - 6, cover.Left, 1);
        Assert.Equal(170 + 6, cover.Right, 1);
    }

    [Fact]
    public void KeepLastNumber_CoversThroughTheLastDotAndStopsBeforeTheLastNumber()
    {
        SKRect cover = Cover(SensitiveDataIPMasking.KeepLastNumber);
        Assert.Equal(40 - 6, cover.Left, 1);
        // "Cam 192.168.10." is 15 characters: the last number starts at x = 150.
        Assert.True(cover.Right >= 150, "cover ends at " + cover.Right);
        Assert.True(cover.Right <= 153, "cover ends at " + cover.Right);
        Assert.Equal(-6, cover.Top, 1);
        Assert.Equal(Height + 6, cover.Bottom, 1);
    }
}
