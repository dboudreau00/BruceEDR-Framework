using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace BruceEDR.Education;

/// <summary>A pseudonymous identifier for the machine a certificate was earned on, and where it came from.</summary>
/// <param name="Id">Sixteen hex characters in four groups, for example <c>3F2A-9C01-77BE-04D1</c>.</param>
/// <param name="IsRandom">
/// True when this PC's own Windows ID could not be read and a random ID, kept in the user's own app data folder,
/// stands in for it. The certificate says so.
/// </param>
public sealed record MachineIdentity(string Id, bool IsRandom);

/// <summary>
/// The machine identifier printed on a certificate instead of a person's name. It is a SHA-256 of the Windows
/// MachineGuid and a fixed BruceEDR salt, cut to 64 bits: the same PC always gets the same ID, but the ID cannot be
/// turned back into the MachineGuid, and no hardware ID, serial number, MAC address, user name or computer name is
/// read or printed.
/// </summary>
public static class MachineIdentifier
{
    /// <summary>Mixed into the hash so the ID matches no other product's hash of the same MachineGuid.</summary>
    public const string Salt = "BruceEDR education certificate machine id, v1";

    private static readonly Regex IdShape = new(@"^[0-9A-F]{4}(-[0-9A-F]{4}){3}$", RegexOptions.CultureInvariant);

    /// <summary>True for a string in the shape <see cref="Derive"/> and the random fallback produce.</summary>
    public static bool IsWellFormed(string id) => IdShape.IsMatch(id ?? "");

    /// <summary>The ID for a MachineGuid. Case and surrounding spaces do not change it.</summary>
    public static string Derive(string machineGuid)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(Salt + "|" + machineGuid.Trim().ToLowerInvariant()));
        return Format(hash.AsSpan(0, 8));
    }

    /// <summary>
    /// The ID for this PC: derived from the MachineGuid when <paramref name="readMachineGuid"/> returns one, otherwise
    /// a random ID read from (or, the first time, written to) <paramref name="fallbackFile"/>.
    /// </summary>
    public static MachineIdentity Resolve(Func<string?> readMachineGuid, string fallbackFile)
    {
        string? guid = null;
        try { guid = readMachineGuid(); } catch { }
        if (guid is not null && Guid.TryParse(guid.Trim(), out _)) return new MachineIdentity(Derive(guid), false);

        try
        {
            if (File.Exists(fallbackFile))
            {
                string stored = File.ReadAllText(fallbackFile).Trim();
                if (IsWellFormed(stored)) return new MachineIdentity(stored, true);
            }
        }
        catch { }

        string id = Format(RandomNumberGenerator.GetBytes(8));
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(fallbackFile)!);
            File.WriteAllText(fallbackFile, id + Environment.NewLine);
        }
        catch { /* not stored: the next certificate gets another random ID, and still says it is random */ }
        return new MachineIdentity(id, true);
    }

    /// <summary>This PC's identity: the MachineGuid from the registry, else the random ID in the user's local app data.</summary>
    public static MachineIdentity ForThisPc() => Resolve(ReadMachineGuid, DefaultFallbackFile());

    /// <summary>Where the random stand-in ID is kept: the user's own local app data folder.</summary>
    public static string DefaultFallbackFile()
        => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "BruceEDR", "education", "machine-id.txt");

    private static string? ReadMachineGuid()
    {
        if (!OperatingSystem.IsWindows()) return null;
        using var hklm = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64);
        using var key = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography");
        return key?.GetValue("MachineGuid") as string;
    }

    private static string Format(ReadOnlySpan<byte> bytes)
    {
        string hex = Convert.ToHexString(bytes);
        return string.Join("-", Enumerable.Range(0, hex.Length / 4).Select(i => hex.Substring(i * 4, 4)));
    }
}

/// <summary>One line of the per-part scores on a certificate, for example <c>Acknowledge speed</c> and <c>12.5 / 15</c>.</summary>
public sealed record CertificatePart(string Name, string Score);

/// <summary>
/// What a certificate states. There is no name field: the certificate identifies a machine (<see cref="MachineId"/>),
/// never a person.
/// </summary>
public sealed record Certificate
{
    public required string SetName { get; init; }
    public required int Incidents { get; init; }
    public required string Letter { get; init; }
    public required int Percent { get; init; }
    public required string Points { get; init; }
    public required int MaxPoints { get; init; }
    public required IReadOnlyList<CertificatePart> Parts { get; init; }
    public required DateOnly Date { get; init; }
    public required string Version { get; init; }
    public required string MachineId { get; init; }
    public required bool MachineIdIsRandom { get; init; }

    /// <summary>The verification code over everything above.</summary>
    public string Code => CertificateCode.Compute(this);

    /// <summary>The certificate for a finished full set. A part of the set earns a report, not a certificate.</summary>
    public static Certificate From(ExerciseReport report, MachineIdentity machine)
    {
        if (!report.FullSet) throw new InvalidOperationException("a certificate is for a completed full set");
        return new Certificate
        {
            SetName = report.SetName,
            Incidents = report.Metrics.Incidents,
            Letter = report.Grade.Letter,
            Percent = report.Grade.Percent,
            Points = GradeRubric.FormatPoints(report.Grade.Points),
            MaxPoints = report.Grade.MaxPoints,
            Parts = report.Grade.Parts.Select(p => new CertificatePart(p.Name,
                p.Applicable ? $"{GradeRubric.FormatPoints(p.Points)} / {p.MaxPoints}" : "not scored")).ToList(),
            Date = report.Date,
            Version = report.Version,
            MachineId = machine.Id,
            MachineIdIsRandom = machine.IsRandom,
        };
    }
}

/// <summary>
/// The certificate's verification code: an HMAC-SHA256 over the grade, the part scores, the date, the set, the version
/// and the machine ID. The key ships inside this open-source program, so the code shows that a certificate was not
/// casually edited; it does not stop a determined forger who reads the source.
/// </summary>
public static class CertificateCode
{
    private static readonly byte[] Key = Encoding.UTF8.GetBytes("BruceEDR education certificate, verification key v1. Public by design: see docs/EDUCATION.md.");

    /// <summary>The text the code is computed over. Every field the certificate prints is in it.</summary>
    public static string Canonical(Certificate c)
    {
        var sb = new StringBuilder();
        sb.Append("set=").Append(c.SetName).Append('\n');
        sb.Append("incidents=").Append(c.Incidents.ToString(CultureInfo.InvariantCulture)).Append('\n');
        sb.Append("grade=").Append(c.Letter).Append('\n');
        sb.Append("percent=").Append(c.Percent.ToString(CultureInfo.InvariantCulture)).Append('\n');
        sb.Append("points=").Append(c.Points).Append('/').Append(c.MaxPoints.ToString(CultureInfo.InvariantCulture)).Append('\n');
        foreach (var p in c.Parts) sb.Append("part=").Append(p.Name).Append(':').Append(p.Score).Append('\n');
        sb.Append("date=").Append(c.Date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)).Append('\n');
        sb.Append("version=").Append(c.Version).Append('\n');
        sb.Append("machine=").Append(c.MachineId).Append(c.MachineIdIsRandom ? " random" : " pc").Append('\n');
        return sb.ToString();
    }

    public static string Compute(Certificate c)
    {
        byte[] mac = HMACSHA256.HashData(Key, Encoding.UTF8.GetBytes(CertificatePdf.ToWinAnsiText(Canonical(c))));
        string hex = Convert.ToHexString(mac.AsSpan(0, 10));
        return string.Join("-", Enumerable.Range(0, 5).Select(i => hex.Substring(i * 4, 4)));
    }
}

/// <summary>What <see cref="CertificatePdf.Verify"/> found.</summary>
public enum CertificateCheck
{
    /// <summary>Everything printed matches the verification code.</summary>
    Valid,
    /// <summary>The certificate was read, but what it prints does not match its code: it was changed.</summary>
    Tampered,
    /// <summary>Not a certificate this program can read (not a PDF, re-saved by an editor, or a field missing).</summary>
    Unreadable
}

/// <summary>
/// Writes the one-page certificate as a minimal PDF 1.4 by hand (no dependency): two standard Type1 fonts
/// (Helvetica and Helvetica-Bold, WinAnsiEncoding), a frame, text lines, an uncompressed content stream, a
/// cross-reference table with exact byte offsets and a trailer. Reads it back to verify.
/// </summary>
public static class CertificatePdf
{
    private const string Title = "Certificate of completion";
    private const string Subtitle = "BruceEDR detection and response exercise";
    private const string PartsHeading = "Score by part:";
    private const string MachineNotePc = "Derived from this PC's Windows ID with SHA-256; it cannot be turned back into hardware details.";
    private const string MachineNoteRandom = "Random ID kept for this Windows user: this PC's own ID could not be read.";

    /// <summary>The text lines in reading order, with the font (bold or not) and size of each.</summary>
    public static IReadOnlyList<(string Text, bool Bold, int Size)> Lines(Certificate c)
    {
        var lines = new List<(string, bool, int)>
        {
            (Title, true, 26),
            (Subtitle, false, 14),
            ("", false, 10),
            ($"Exercise set: {c.SetName} ({c.Incidents.ToString(CultureInfo.InvariantCulture)} incidents)", false, 12),
            ("", false, 2),
            ($"Grade: {c.Letter} ({c.Percent.ToString(CultureInfo.InvariantCulture)}%, {c.Points} of {c.MaxPoints.ToString(CultureInfo.InvariantCulture)} points)", true, 18),
            ("", false, 6),
            (PartsHeading, true, 12),
        };
        foreach (var p in c.Parts) lines.Add(($"{p.Name}: {p.Score}", false, 11));
        lines.Add(("", false, 8));
        lines.Add(($"Date: {c.Date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}", false, 12));
        lines.Add(($"BruceEDR version: {c.Version}", false, 12));
        lines.Add(($"Machine ID: {c.MachineId}", false, 12));
        lines.Add((c.MachineIdIsRandom ? MachineNoteRandom : MachineNotePc, false, 9));
        lines.Add(("No name is recorded: this certificate identifies a machine, not a person.", false, 9));
        lines.Add(("", false, 8));
        lines.Add(($"Verification code: {c.Code}", true, 12));
        lines.Add(("Check it on any copy of BruceEDR: BruceEDR.exe --verify-certificate <this file>", false, 9));
        lines.Add(("The code shows casual edits; the key is public in BruceEDR's source, so it cannot stop a determined forger.", false, 9));
        lines.Add(("A simulated lab exercise: the incidents were replays, and nothing ran on or was changed on the PC.", false, 9));
        return lines;
    }

    /// <summary>The certificate as PDF bytes.</summary>
    public static byte[] Write(Certificate c)
    {
        var content = new StringBuilder();
        // Frame: a thick outer border and a thin inner one.
        content.Append("0.13 0.27 0.47 RG 4 w 28 28 539 786 re S\n");
        content.Append("0.55 0.62 0.72 RG 1 w 40 40 515 762 re S\n");
        content.Append("0.13 0.27 0.47 rg 40 742 515 60 re f\n");
        content.Append("BT /F2 22 Tf 1 1 1 rg 1 0 0 1 60 762 Tm (BruceEDR) Tj ET\n");
        double y = 700;
        content.Append("0 0 0 rg\n");
        foreach (var (text, bold, size) in Lines(c))
        {
            if (text.Length > 0)
                content.Append("BT /").Append(bold ? "F2" : "F1").Append(' ').Append(size.ToString(CultureInfo.InvariantCulture))
                       .Append(" Tf 1 0 0 1 60 ").Append(y.ToString("0", CultureInfo.InvariantCulture))
                       .Append(" Tm (").Append(Escape(text)).Append(") Tj ET\n");
            y -= size + 9;
        }
        content.Append("0.55 0.62 0.72 RG 1 w 60 70 m 535 70 l S\n");

        string stream = content.ToString();
        var objects = new[]
        {
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
            "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
            $"<< /Length {Encoding.Latin1.GetByteCount(stream).ToString(CultureInfo.InvariantCulture)} >>\nstream\n{stream}endstream",
            $"<< /Title ({Escape(Title + ", " + c.SetName)}) /Producer (BruceEDR {Escape(c.Version)}) /CreationDate (D:{c.Date.ToString("yyyyMMdd", CultureInfo.InvariantCulture)}000000Z) >>",
        };

        var pdf = new StringBuilder();
        pdf.Append("%PDF-1.4\n%âãÏÓ\n");
        var offsets = new List<int>();
        for (int i = 0; i < objects.Length; i++)
        {
            offsets.Add(Encoding.Latin1.GetByteCount(pdf.ToString()));
            pdf.Append((i + 1).ToString(CultureInfo.InvariantCulture)).Append(" 0 obj\n").Append(objects[i]).Append("\nendobj\n");
        }
        int xref = Encoding.Latin1.GetByteCount(pdf.ToString());
        pdf.Append("xref\n0 ").Append((objects.Length + 1).ToString(CultureInfo.InvariantCulture)).Append('\n');
        pdf.Append("0000000000 65535 f \n");
        foreach (int o in offsets) pdf.Append(o.ToString("D10", CultureInfo.InvariantCulture)).Append(" 00000 n \n");
        pdf.Append("trailer\n<< /Size ").Append((objects.Length + 1).ToString(CultureInfo.InvariantCulture))
           .Append(" /Root 1 0 R /Info 7 0 R >>\nstartxref\n").Append(xref.ToString(CultureInfo.InvariantCulture)).Append("\n%%EOF\n");
        return Encoding.Latin1.GetBytes(pdf.ToString());
    }

    /// <summary>
    /// Text as the PDF can show it with WinAnsiEncoding through Latin-1 bytes: printable ASCII and the Latin-1 letters;
    /// anything else (dashes, curly quotes, other scripts, control characters) becomes '?'.
    /// </summary>
    public static string ToWinAnsiText(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (char ch in s)
            sb.Append(ch == '\n' || (ch >= 0x20 && ch <= 0x7E) || (ch >= 0xA0 && ch <= 0xFF) ? ch : '?');
        return sb.ToString();
    }

    /// <summary>A PDF literal string body: WinAnsi only, with backslash and both parentheses escaped.</summary>
    public static string Escape(string s)
    {
        var sb = new StringBuilder(s.Length + 8);
        foreach (char ch in ToWinAnsiText(s.Replace('\n', ' ')))
        {
            if (ch is '\\' or '(' or ')') sb.Append('\\');
            sb.Append(ch);
        }
        return sb.ToString();
    }

    // An unescaped '(' ends the attempt (Write escapes every one): without that, a file of them took minutes to read.
    private static readonly Regex ShownText = new(@"\((?<s>(?:\\.|[^\\()])*)\)\s*Tj", RegexOptions.CultureInvariant | RegexOptions.Singleline);

    /// <summary>A certificate is a few kilobytes; a much larger file is not one and is not searched.</summary>
    private const int MaxBytes = 64 * 1024;

    /// <summary>Every string the page shows, in order, unescaped.</summary>
    public static IReadOnlyList<string> ShownStrings(byte[] pdf)
    {
        string text = Encoding.Latin1.GetString(pdf);
        return ShownText.Matches(text).Select(m => Unescape(m.Groups["s"].Value)).ToList();
    }

    /// <summary>
    /// Reads a certificate back from what the page shows, and checks its verification code. Fails closed: a file this
    /// program did not write the way it writes certificates is <see cref="CertificateCheck.Unreadable"/>, never valid.
    /// </summary>
    public static (CertificateCheck Result, string Message, Certificate? Certificate) Verify(byte[] pdf)
    {
        if (pdf.Length < 16 || Encoding.Latin1.GetString(pdf, 0, 8) != "%PDF-1.4")
            return (CertificateCheck.Unreadable, "This is not a PDF written by BruceEDR (it does not start with %PDF-1.4).", null);
        if (pdf.Length > MaxBytes)
            return (CertificateCheck.Unreadable, $"This file is larger than {MaxBytes / 1024} KB, which no certificate BruceEDR writes is.", null);
        var shown = ShownStrings(pdf);
        string? Find(string prefix) => shown.FirstOrDefault(s => s.StartsWith(prefix, StringComparison.Ordinal))?[prefix.Length..];

        var set = Regex.Match(Find("Exercise set: ") ?? "", @"^(?<n>.+) \((?<i>\d+) incidents\)$");
        var grade = Regex.Match(Find("Grade: ") ?? "", @"^(?<l>[A-F]) \((?<p>\d+)%, (?<pts>\d+\.\d) of (?<max>\d+) points\)$");
        string? date = Find("Date: "), version = Find("BruceEDR version: "), machine = Find("Machine ID: "), code = Find("Verification code: ");
        int partsAt = shown.ToList().IndexOf(PartsHeading);
        int dateAt = shown.ToList().FindIndex(s => s.StartsWith("Date: ", StringComparison.Ordinal));
        bool random = shown.Contains(MachineNoteRandom);
        if (!set.Success || !grade.Success || date is null || version is null || machine is null || code is null ||
            partsAt < 0 || dateAt <= partsAt || (!random && !shown.Contains(MachineNotePc)) ||
            !DateOnly.TryParseExact(date, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var day))
            return (CertificateCheck.Unreadable, "A certificate field could not be read. A PDF editor that re-saves the file can make it unreadable; check the original file.", null);

        var parts = new List<CertificatePart>();
        for (int i = partsAt + 1; i < dateAt; i++)
        {
            int colon = shown[i].LastIndexOf(": ", StringComparison.Ordinal);
            if (colon <= 0) return (CertificateCheck.Unreadable, "A part score could not be read.", null);
            parts.Add(new CertificatePart(shown[i][..colon], shown[i][(colon + 2)..]));
        }

        if (!int.TryParse(set.Groups["i"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int incidents) ||
            !int.TryParse(grade.Groups["p"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int percent) ||
            !int.TryParse(grade.Groups["max"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int maxPoints))
            return (CertificateCheck.Unreadable, "A certificate number could not be read.", null);

        var cert = new Certificate
        {
            SetName = set.Groups["n"].Value,
            Incidents = incidents,
            Letter = grade.Groups["l"].Value,
            Percent = percent,
            Points = grade.Groups["pts"].Value,
            MaxPoints = maxPoints,
            Parts = parts,
            Date = day,
            Version = version,
            MachineId = machine,
            MachineIdIsRandom = random,
        };
        if (!string.Equals(cert.Code, code.Trim(), StringComparison.OrdinalIgnoreCase))
            return (CertificateCheck.Tampered, "The certificate does NOT match its verification code: something on it was changed after BruceEDR wrote it.", cert);
        var band = GradeRubric.BandFor(cert.Percent);
        if (band.Letter != cert.Letter)
            return (CertificateCheck.Tampered, $"The grade letter {cert.Letter} does not belong to {cert.Percent}%.", cert);
        // The code covers the fields only. What a viewer shows can be changed without touching them (an editor's Save appends a new
        // page to the file; a line can be drawn over another), so the file must also be, byte for byte, the one these fields make.
        if (!pdf.AsSpan().SequenceEqual(Write(cert)))
            return (CertificateCheck.Tampered, "The file is not as BruceEDR wrote it: it was changed or saved again by another program, " +
                                               "so what it shows may differ from what was graded. Check the original file.", cert);
        return (CertificateCheck.Valid, "The certificate matches its verification code: it has not been edited since BruceEDR wrote it.", cert);
    }

    private static string Unescape(string s)
    {
        var sb = new StringBuilder(s.Length);
        for (int i = 0; i < s.Length; i++)
        {
            char ch = s[i];
            if (ch != '\\' || i + 1 >= s.Length) { sb.Append(ch); continue; }
            char n = s[++i];
            switch (n)
            {
                case 'n': sb.Append('\n'); break;
                case 'r': sb.Append('\r'); break;
                case 't': sb.Append('\t'); break;
                case 'b': sb.Append('\b'); break;
                case 'f': sb.Append('\f'); break;
                default:
                    if (n is >= '0' and <= '7')
                    {
                        int v = n - '0', k = 1;
                        while (k < 3 && i + 1 < s.Length && s[i + 1] is >= '0' and <= '7') { v = v * 8 + (s[++i] - '0'); k++; }
                        sb.Append((char)(v & 0xFF));
                    }
                    else sb.Append(n);
                    break;
            }
        }
        return sb.ToString();
    }
}
