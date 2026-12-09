#region License Information (GPL v3)

/*
    ShareX - A program that allows you to take screenshots and share any file type
    Copyright (c) 2007-2026 ShareX Team

    This program is free software; you can redistribute it and/or
    modify it under the terms of the GNU General Public License
    as published by the Free Software Foundation; either version 2
    of the License, or (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program; if not, write to the Free Software
    Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.

    Optionally you can also view the license at <http://www.gnu.org/licenses/>.
*/

#endregion License Information (GPL v3)

namespace ShareX.Tools;

// Finds MAC addresses in a line of text read by OCR. A missed address is shared in full, so this looks at the shape of
// the text rather than asking for an exact pattern: a label or a word may be glued to either end of an address, one
// separator may be misread, padded or missing, and a character or two may be read as a letter that is not hex.
// Three ways of writing an address are known:
//   pairs    AC:CC:8E:12:34:56, AC-CC-8E-12-34-56 (and longer identifiers written the same way)
//   dotted   ACCC.8E12.3456
//   plain    ACCC8E123456, as in the serial number of a camera
internal static class MACAddressFinder
{
    private readonly record struct Run(int Start, int Length)
    {
        public int End => Start + Length;
    }

    private enum SeparatorKind
    {
        None,
        // A lone colon or hyphen.
        Strict,
        // A colon or hyphen with a space next to it, or a character OCR gives for one.
        Substitute,
        Space,
        // No separator at all: two pairs read as one run of four.
        Dropped
    }

    private readonly record struct Separator(SeparatorKind Kind, char Character = '\0');

    public static List<SensitiveDataMatch> Find(string text, bool keepLast4)
    {
        List<SensitiveDataMatch> matches = [];
        List<Run> runs = GetRuns(text);
        FindPairs(text, runs, keepLast4, matches);
        FindDotted(text, runs, keepLast4, matches);
        FindPlain(text, runs, keepLast4, matches);
        return matches;
    }

    private static bool IsWordCharacter(char c) => char.IsAsciiLetterOrDigit(c) || c == '|';

    // A hex character, or one of the letters OCR mixes up with a digit.
    private static bool IsHexLike(char c) => char.IsAsciiHexDigit(c) || c is 'O' or 'o' or 'I' or 'l' or '|' or 'S' or 's' or 'Z' or 'z';

    private static List<Run> GetRuns(string text)
    {
        List<Run> runs = [];

        for (int i = 0; i < text.Length;)
        {
            if (!IsWordCharacter(text[i]))
            {
                i++;
                continue;
            }

            int start = i;

            while (i < text.Length && IsWordCharacter(text[i]))
            {
                i++;
            }

            runs.Add(new Run(start, i - start));
        }

        return runs;
    }

    private static Separator GetPairSeparator(string text, int start, int end)
    {
        ReadOnlySpan<char> between = text.AsSpan(start, end - start);

        if (between.Length == 1)
        {
            char c = between[0];
            return c is ':' or '-' ? new Separator(SeparatorKind.Strict, c) : c == ' ' ? new Separator(SeparatorKind.Space) :
                IsPairSubstitute(c) ? new Separator(SeparatorKind.Substitute) : new Separator(SeparatorKind.None);
        }

        if (between.Length is 2 or 3)
        {
            ReadOnlySpan<char> core = between;

            if (core[0] == ' ')
            {
                core = core[1..];
            }

            if (core.Length > 1 && core[^1] == ' ')
            {
                core = core[..^1];
            }

            if (core.Length == 1 && (core[0] is ':' or '-' || IsPairSubstitute(core[0])))
            {
                return new Separator(SeparatorKind.Substitute);
            }
        }

        return new Separator(SeparatorKind.None);
    }

    private static bool IsPairSubstitute(char c) => c is ';' or '.' or ',' or '_' or '–' or '—';

    #region Pairs

    private static void FindPairs(string text, List<Run> runs, bool keepLast4, List<SensitiveDataMatch> matches)
    {
        for (int i = 0; i < runs.Count;)
        {
            if (runs[i].Length < 2)
            {
                i++;
                continue;
            }

            // A chain: runs joined by separators. The runs inside it are pairs, or two pairs with the separator lost.
            // The runs at its ends may be longer, since a label or a word can be glued to an address.
            List<Separator> separators = [];
            bool usedSpace = false;
            int j = i;

            while (j + 1 < runs.Count && runs[j + 1].Length >= 2 && (j == i || runs[j].Length is 2 or 4))
            {
                Separator separator = GetPairSeparator(text, runs[j].End, runs[j + 1].Start);

                if (separator.Kind == SeparatorKind.Space)
                {
                    // A space is taken for a misread separator once, and only between two plain pairs.
                    if (usedSpace || runs[j].Length != 2 || runs[j + 1].Length != 2)
                    {
                        break;
                    }

                    usedSpace = true;
                }
                else if (separator.Kind == SeparatorKind.None)
                {
                    break;
                }

                separators.Add(separator);
                j++;
            }

            if (j > i)
            {
                AddPairChain(text, runs, i, j, separators, keepLast4, matches);
            }

            // The last run of a chain can be the first run of the next one.
            i = j > i ? j : i + 1;
        }
    }

    private static void AddPairChain(string text, List<Run> runs, int first, int last, List<Separator> runSeparators, bool keepLast4,
        List<SensitiveDataMatch> matches)
    {
        // The pairs that are certain: runs of two, and runs of four inside the chain.
        List<int> pairs = [];
        List<Separator> separators = [];

        void AddRun(int index, Separator before)
        {
            Run run = runs[index];

            if (pairs.Count > 0)
            {
                separators.Add(before);
            }

            pairs.Add(run.Start);

            if (run.Length == 4)
            {
                separators.Add(new Separator(SeparatorKind.Dropped));
                pairs.Add(run.Start + 2);
            }
        }

        bool firstIsCertain = runs[first].Length == 2;
        bool lastIsCertain = runs[last].Length == 2;
        int from = firstIsCertain ? first : first + 1;
        int to = lastIsCertain ? last : last - 1;

        for (int index = from; index <= to; index++)
        {
            AddRun(index, index > first ? runSeparators[index - first - 1] : default);
        }

        // The runs at the ends are used only when the address is not whole without them: the end of a glued label
        // ("MACAC:CC:..."), the start of a glued word ("...:34:56Axis") or two pairs with the separator lost.
        if (!firstIsCertain && pairs.Count < 6 && from <= to + 1)
        {
            Run run = runs[first];
            Separator after = runSeparators[0];

            if (run.Length == 4 && pairs.Count == 4)
            {
                pairs.InsertRange(0, [run.Start, run.Start + 2]);
                separators.InsertRange(0, [new Separator(SeparatorKind.Dropped), after]);
            }
            else
            {
                pairs.Insert(0, run.End - 2);

                if (pairs.Count > 1)
                {
                    separators.Insert(0, after);
                }
            }
        }

        if (!lastIsCertain && pairs.Count < 6)
        {
            Run run = runs[last];
            Separator before = runSeparators[^1];

            if (pairs.Count > 0)
            {
                separators.Add(before);
            }

            pairs.Add(run.Start);

            if (run.Length == 4 && pairs.Count == 5)
            {
                separators.Add(new Separator(SeparatorKind.Dropped));
                pairs.Add(run.Start + 2);
            }
        }

        int space = separators.FindIndex(separator => separator.Kind == SeparatorKind.Space);

        if (space < 0 || (pairs.Count == 6 && space >= 1 && space <= 3))
        {
            AddPairs(text, pairs, separators, keepLast4, matches);
        }
        else
        {
            // The space was a real one: what is on each side of it stands on its own.
            AddPairs(text, pairs.GetRange(0, space + 1), separators.GetRange(0, space), keepLast4, matches);
            AddPairs(text, pairs.GetRange(space + 1, pairs.Count - space - 1), separators.GetRange(space + 1, separators.Count - space - 1),
                keepLast4, matches);
        }
    }

    private static void AddPairs(string text, List<int> pairs, List<Separator> separators, bool keepLast4, List<SensitiveDataMatch> matches)
    {
        int count = pairs.Count;

        if (count < 6)
        {
            return;
        }

        // Nearly all separators have to be the same colon or hyphen.
        int colons = separators.Count(separator => separator.Kind == SeparatorKind.Strict && separator.Character == ':');
        int hyphens = separators.Count(separator => separator.Kind == SeparatorKind.Strict && separator.Character == '-');
        int irregular = separators.Count - Math.Max(colons, hyphens);

        if (irregular > Math.Max(1, separators.Count / 5))
        {
            return;
        }

        int start = pairs[0];
        int end = pairs[^1] + 2;
        string characters = string.Concat(pairs.Select(pair => text.Substring(pair, 2)));

        if (characters.Count(c => !IsHexLike(c)) > count / 3 || (count == 6 && IsUnsetOrBroadcast(characters)))
        {
            return;
        }

        matches.Add(keepLast4 ? new SensitiveDataMatch(SensitiveDataType.MACAddress, start, pairs[^2] - start, KeepsNext: true) :
            new SensitiveDataMatch(SensitiveDataType.MACAddress, start, end - start));
    }

    #endregion Pairs

    #region Dotted

    private static void FindDotted(string text, List<Run> runs, bool keepLast4, List<SensitiveDataMatch> matches)
    {
        for (int i = 0; i + 2 < runs.Count; i++)
        {
            Run a = runs[i], b = runs[i + 1], c = runs[i + 2];

            if (a.Length < 4 || b.Length != 4 || c.Length < 4)
            {
                continue;
            }

            int dots = 0, irregular = 0;

            foreach ((int from, int to) in (ReadOnlySpan<(int, int)>)[(a.End, b.Start), (b.End, c.Start)])
            {
                string between = text[from..to];

                if (between == ".")
                {
                    dots++;
                }
                else if (between is "," or " " or ". " or " ." or ", ")
                {
                    irregular++;
                }
            }

            if (dots == 0 || dots + irregular != 2)
            {
                continue;
            }

            // A label may be glued to the first group and a word to the last one.
            int start = a.End - 4;
            int end = c.Start + 4;
            string characters = string.Concat(text.AsSpan(start, 4), text.AsSpan(b.Start, 4), text.AsSpan(c.Start, 4));

            if (!IsPlainOrDottedAddress(characters, maxOdd: 1))
            {
                continue;
            }

            matches.Add(keepLast4 ? new SensitiveDataMatch(SensitiveDataType.MACAddress, start, c.Start - start, KeepsNext: true) :
                new SensitiveDataMatch(SensitiveDataType.MACAddress, start, end - start));
        }
    }

    #endregion Dotted

    #region Plain

    private static void FindPlain(string text, List<Run> runs, bool keepLast4, List<SensitiveDataMatch> matches)
    {
        foreach (Run run in runs)
        {
            if (run.Length == 12)
            {
                // One character may be read as a letter that is not hex.
                if (IsPlainOrDottedAddress(text.Substring(run.Start, 12), maxOdd: 1))
                {
                    AddPlain(run.Start, run.End, keepLast4, matches);
                }
            }
            else if (run.Length > 12)
            {
                // A label or a word is glued to the address: look inside for twelve characters that can be one.
                for (int i = run.Start; i < run.End;)
                {
                    if (!IsHexLike(text[i]))
                    {
                        i++;
                        continue;
                    }

                    int start = i;

                    while (i < run.End && IsHexLike(text[i]))
                    {
                        i++;
                    }

                    FindPlainInside(text, start, i, isWholeRun: start == run.Start && i == run.End, keepLast4, matches);
                }
            }
        }
    }

    private static void FindPlainInside(string text, int start, int end, bool isWholeRun, bool keepLast4, List<SensitiveDataMatch> matches)
    {
        int length = end - start;

        if (length < 12)
        {
            return;
        }

        ReadOnlySpan<char> span = text.AsSpan(start, length);
        bool isHex = !span.ContainsAnyExcept("0123456789ABCDEFabcdef");

        // A longer run of nothing but hex on its own is a hash or an identifier, unless it is several addresses in a row.
        if (isHex && isWholeRun && length % 12 != 0)
        {
            return;
        }

        // The address is where the most characters are really hex: the "e" and "I" of a glued "DeviceID" are hex-like
        // too. When several places are as good, all of them are covered.
        int best = -1, firstBest = 0, lastBest = 0;

        for (int offset = 0; offset + 12 <= length; offset++)
        {
            int score = 0;

            foreach (char c in span.Slice(offset, 12))
            {
                if (char.IsAsciiHexDigit(c))
                {
                    score++;
                }
            }

            if (score > best)
            {
                best = score;
                firstBest = offset;
            }

            if (score == best)
            {
                lastBest = offset;
            }
        }

        if (IsPlainOrDottedAddress(text.Substring(start + firstBest, lastBest + 12 - firstBest), maxOdd: 0))
        {
            AddPlain(start + firstBest, start + lastBest + 12, keepLast4, matches);
        }
    }

    private static void AddPlain(int start, int end, bool keepLast4, List<SensitiveDataMatch> matches)
    {
        matches.Add(keepLast4 ? new SensitiveDataMatch(SensitiveDataType.MACAddress, start, end - 4 - start, KeepsNext: true) :
            new SensitiveDataMatch(SensitiveDataType.MACAddress, start, end - start));
    }

    #endregion Plain

    // Without separators to go by, an address needs a digit and a letter, so words and plain numbers such as
    // timestamps are left alone.
    private static bool IsPlainOrDottedAddress(string characters, int maxOdd)
    {
        return characters.Any(char.IsAsciiDigit) && characters.Any(c => char.IsAsciiLetter(c) || c == '|') &&
            characters.Count(c => !IsHexLike(c)) <= maxOdd && !IsUnsetOrBroadcast(characters);
    }

    // The unset (all zeros) and broadcast (all F) addresses say nothing about a device, so they are left alone.
    private static bool IsUnsetOrBroadcast(string characters)
    {
        return characters.All(c => c is '0' or 'O' or 'o') || characters.All(c => c is 'F' or 'f');
    }
}
