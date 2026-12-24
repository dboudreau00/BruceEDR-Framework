using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using BruceEDR.Education;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>The certificate: a hand-written PDF that parses, a code that catches edits, and a machine ID that names no one.</summary>
public sealed class EducationCertificateTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-cert-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    internal static Certificate Sample(string set = "BruceEDR starter set", bool random = false) => new()
    {
        SetName = set,
        Incidents = 10,
        Letter = "B",
        Percent = 84,
        Points = "84.0",
        MaxPoints = 100,
        Parts = GradeRubric.Parts.Select(p => new CertificatePart(p.Name, p.Id == "rpo" ? "not scored" : string.Format(CultureInfo.InvariantCulture, "{0:0.0} / {1}", p.Points * 0.84, p.Points))).ToList(),
        Date = new DateOnly(2026, 12, 13),
        Version = "3.8.0",
        MachineId = "3F2A-9C01-77BE-04D1",
        MachineIdIsRandom = random,
    };

    [Fact]
    public void The_pdf_is_structurally_valid_with_exact_xref_offsets_and_a_trailer()
    {
        byte[] pdf = CertificatePdf.Write(Sample());
        string text = Encoding.Latin1.GetString(pdf);

        Assert.StartsWith("%PDF-1.4\n", text);
        Assert.EndsWith("%%EOF\n", text);
        int startxref = int.Parse(Regex.Match(text, @"startxref\n(\d+)\n%%EOF\n$").Groups[1].Value, CultureInfo.InvariantCulture);
        Assert.Equal(text.IndexOf("\nxref\n", StringComparison.Ordinal) + 1, startxref);
        Assert.StartsWith("xref\n0 8\n0000000000 65535 f \n", text[startxref..]);

        var entries = Regex.Matches(text[startxref..], @"(\d{10}) 00000 n \n").Select(m => int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture)).ToList();
        Assert.Equal(7, entries.Count);
        for (int i = 0; i < entries.Count; i++)
            Assert.StartsWith($"{i + 1} 0 obj\n", text[entries[i]..]);

        Assert.Matches(@"trailer\n<< /Size 8 /Root 1 0 R /Info 7 0 R >>", text);
        int length = int.Parse(Regex.Match(text, @"<< /Length (\d+) >>\nstream\n").Groups[1].Value, CultureInfo.InvariantCulture);
        int streamStart = text.IndexOf("stream\n", StringComparison.Ordinal) + "stream\n".Length;
        Assert.Equal("endstream", text.Substring(streamStart + length, "endstream".Length));
        Assert.Contains("/BaseFont /Helvetica /Encoding /WinAnsiEncoding", text);
        Assert.Contains("/BaseFont /Helvetica-Bold", text);
    }

    [Fact]
    public void The_page_shows_the_title_grade_parts_date_version_machine_and_code_and_no_name()
    {
        var c = Sample();
        var shown = CertificatePdf.ShownStrings(CertificatePdf.Write(c));
        Assert.Contains("Certificate of completion", shown);
        Assert.Contains("Exercise set: BruceEDR starter set (10 incidents)", shown);
        Assert.Contains("Grade: B (84%, 84.0 of 100 points)", shown);
        Assert.Contains("Data loss (RPO): not scored", shown);
        Assert.Contains("Date: 2026-12-13", shown);
        Assert.Contains("BruceEDR version: 3.8.0", shown);
        Assert.Contains("Machine ID: 3F2A-9C01-77BE-04D1", shown);
        Assert.Contains("Verification code: " + c.Code, shown);
        Assert.Contains(shown, s => s.Contains("not a person", StringComparison.Ordinal));

        // There is nowhere to put a name: no property of the certificate holds a person's or a computer's name.
        foreach (var p in typeof(Certificate).GetProperties())
            Assert.DoesNotMatch("(?i)^(name|learner|user|person|student|computer|host)", p.Name);
    }

    [Fact]
    public void Text_is_escaped_and_kept_to_winansi()
    {
        var c = Sample(set: "Set (one) \\ two \u2014 three \u4e2d");
        byte[] pdf = CertificatePdf.Write(c);
        string raw = Encoding.Latin1.GetString(pdf);
        Assert.Contains(@"Exercise set: Set \(one\) \\ two ? three ? \(10 incidents\)", raw);
        Assert.Contains("Exercise set: Set (one) \\ two ? three ? (10 incidents)", CertificatePdf.ShownStrings(pdf));
        Assert.All(pdf, b => Assert.True(b == '\n' || (b >= 0x20 && b <= 0x7E) || b >= 0xA0, $"byte 0x{b:X2}"));
        Assert.Equal(CertificateCheck.Valid, CertificatePdf.Verify(pdf).Result);
    }

    [Fact]
    public void A_certificate_verifies_and_any_edit_to_what_it_shows_is_caught()
    {
        byte[] pdf = CertificatePdf.Write(Sample());
        var (result, _, cert) = CertificatePdf.Verify(pdf);
        Assert.Equal(CertificateCheck.Valid, result);
        Assert.Equal("B", cert!.Letter);

        byte[] Edit(string from, string to)
        {
            Assert.Equal(from.Length, to.Length);   // same length, so the PDF's offsets stay right and only the content changes (parentheses are escaped in the file)
            string t = Encoding.Latin1.GetString(pdf);
            Assert.Contains(from, t);
            return Encoding.Latin1.GetBytes(t.Replace(from, to));
        }
        Assert.Equal(CertificateCheck.Tampered, CertificatePdf.Verify(Edit(@"Grade: B \(84%", @"Grade: A \(94%")).Result);
        Assert.Equal(CertificateCheck.Tampered, CertificatePdf.Verify(Edit("Machine ID: 3F2A", "Machine ID: 3F2B")).Result);
        Assert.Equal(CertificateCheck.Tampered, CertificatePdf.Verify(Edit("Date: 2026-12-13", "Date: 2025-12-13")).Result);
        Assert.Equal(CertificateCheck.Tampered, CertificatePdf.Verify(Edit(@"Grade: B \(84%", @"Grade: A \(84%")).Result);
        Assert.Equal(CertificateCheck.Unreadable, CertificatePdf.Verify(Edit("Machine ID: ", "Machine Id: ")).Result);
        Assert.Equal(CertificateCheck.Unreadable, CertificatePdf.Verify(Encoding.ASCII.GetBytes("not a pdf at all, just text")).Result);
    }

    [Fact]
    public void Anything_added_to_the_file_is_caught_even_when_the_original_text_is_still_in_it()
    {
        string genuine = Encoding.Latin1.GetString(CertificatePdf.Write(Sample()));
        const string drawn = "BT /F2 18 Tf 1 0 0 1 60 500 Tm [(Grade: A \\(99%\\))] TJ ET\n";
        // What a PDF editor does on Save: new objects and a new table after the old end of file, the old bytes left in place.
        string appended = genuine + "6 0 obj\n<< /Length " + drawn.Length + " >>\nstream\n" + drawn + "endstream\nendobj\n%%EOF\n";
        // And a line drawn over the old one by hand, in a text editor.
        int at = genuine.IndexOf("endstream", StringComparison.Ordinal);
        string drawnOver = genuine[..at] + drawn + genuine[at..];

        foreach (var edited in new[] { appended, drawnOver, genuine + "\n" })
        {
            var (result, message, _) = CertificatePdf.Verify(Encoding.Latin1.GetBytes(edited));
            Assert.Equal(CertificateCheck.Tampered, result);
            Assert.Contains("changed or saved again", message);
        }
    }

    [Fact]
    public void A_large_file_is_refused_at_once()
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        byte[] crafted = Encoding.ASCII.GetBytes("%PDF-1.4\n" + new string('(', 1024 * 1024));
        Assert.Equal(CertificateCheck.Unreadable, CertificatePdf.Verify(crafted).Result);
        // Under the size limit too: every '(' was once tried to the end of the file.
        Assert.Equal(CertificateCheck.Unreadable, CertificatePdf.Verify(crafted[..(64 * 1024)]).Result);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(30), $"took {sw.Elapsed}");
    }

    /// <summary>
    /// The check writes the certificate again and compares every byte, so a change to what <see cref="CertificatePdf.Write"/>
    /// writes would call every certificate issued before it edited. This is the file 3.8.0 wrote for the same fields.
    /// </summary>
    [Fact]
    public void The_bytes_of_a_certificate_stay_what_earlier_versions_wrote()
        => Assert.Equal("DE0C73E0FC919780F38C1886B0C55055F8F1044579C52D6C24F4E20BCF56F439", Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(CertificatePdf.Write(Sample()))));

    [Fact]
    public void The_machine_id_is_a_stable_salted_hash_that_does_not_show_the_machine_guid()
    {
        const string guid = "6f1c2a9e-3b4d-4e5f-8a7b-9c0d1e2f3a4b";
        string id = MachineIdentifier.Derive(guid);
        Assert.True(MachineIdentifier.IsWellFormed(id), id);
        Assert.Equal(id, MachineIdentifier.Derive("  " + guid.ToUpperInvariant() + " "));
        Assert.NotEqual(id, MachineIdentifier.Derive("6f1c2a9e-3b4d-4e5f-8a7b-9c0d1e2f3a4c"));
        foreach (var part in guid.Split('-')) Assert.DoesNotContain(part.ToUpperInvariant(), id.Replace("-", ""));

        var m = MachineIdentifier.Resolve(() => guid, Path.Combine(_dir, "never-written.txt"));
        Assert.Equal(new MachineIdentity(id, false), m);
        Assert.False(File.Exists(Path.Combine(_dir, "never-written.txt")));
    }

    [Fact]
    public void Without_a_machine_guid_a_random_id_is_stored_once_and_reused_and_said_to_be_random()
    {
        string file = Path.Combine(_dir, "sub", "machine-id.txt");
        var first = MachineIdentifier.Resolve(() => null, file);
        Assert.True(first.IsRandom);
        Assert.True(MachineIdentifier.IsWellFormed(first.Id));
        Assert.Equal(first, MachineIdentifier.Resolve(() => throw new UnauthorizedAccessException(), file));
        Assert.Equal(first, MachineIdentifier.Resolve(() => "not a guid", file));

        File.WriteAllText(file, "garbage");
        var fresh = MachineIdentifier.Resolve(() => null, file);
        Assert.True(fresh.IsRandom);
        Assert.NotEqual(first.Id, fresh.Id);
        Assert.Contains(CertificatePdf.Lines(Sample(random: true)), l => l.Text.Contains("could not be read", StringComparison.Ordinal));
    }

    [Fact]
    public void A_part_of_the_set_earns_no_certificate()
    {
        var s = new ExerciseSession(new[] { EducationExerciseTests.Incidents()[0] }, null, "x", fullSet: false);
        ExercisePlayer.RunToEnd(s, null);
        var r = ExerciseReportBuilder.Build(s, new DateOnly(2026, 12, 13), "3.8.0");
        Assert.Throws<InvalidOperationException>(() => Certificate.From(r, new MachineIdentity("0000-0000-0000-0000", false)));
    }

}
