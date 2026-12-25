using System.Diagnostics;
using System.Text;
using BruceEDR.Configuration;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// A save changes only what changed: comments, unknown settings, the order of the keys, the formatting and the line endings of
/// bruce.config.json stay. What cannot be changed in place is written whole, and the person is told.
/// </summary>
public sealed class ConfigPatchTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-patch-" + Guid.NewGuid().ToString("N"));
    private readonly string _path;

    public ConfigPatchTests()
    {
        Directory.CreateDirectory(_dir);
        _path = Path.Combine(_dir, "bruce.config.json");
    }

    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

    /// <summary>Writes <paramref name="text"/>, loads it, changes it, saves it, and returns the file's text and what the person is told.</summary>
    private (string Text, string Note) Edit(string text, Action<BruceConfig>? change = null)
    {
        File.WriteAllText(_path, text);
        var cfg = ConfigLoader.Load(_path);
        change?.Invoke(cfg);
        ConfigLoader.Save(cfg, _path);
        Assert.Equal(new[] { _path }, Directory.GetFiles(_dir));
        return (File.ReadAllText(_path), cfg.SaveNote);
    }

    private const string Commented = """
        // Ours, do not deploy elsewhere.
        {
          /* who looks after this PC */
          "_owner": "desk 4",
          "response": {
            "mode": "Enforce", // agreed in March
            "ticket": 1204     // no such setting
          },
          "allowlist": {
            "publishers": [
              // --- ours

              "Example Works",   // builds the till
              "Microsoft Windows"
              // more to come
            ],
          },
          "watchlist": {
            "entries": [
              // From the March incident.
              { "match": "name", "value": "badtool", "action": "warn", "ref": "IR-1" }, // still seen
              // Remote help, not ours.
              { "match": "name", "value": "remotehelp", "action": "quarantine" },
            ]
          }
        }
        // end

        """;

    public static TheoryData<string> Texts()
    {
        var all = new TheoryData<string>
        {
            "{}", "{ }", "{\n}\n", "{\"response\":{\"mode\":\"enforce\"},\"detection\":{\"warnThreshold\":45}}",
            "{ \"response\": null, \"watchlist\": { \"entries\": [ null ] } }",
            Commented,
        };
        all.Add(File.ReadAllText(TeachingFixtures.RepoFile("bruce.config.json")));
        foreach (string file in Released()) all.Add(File.ReadAllText(file));
        return all;
    }

    private static string[] Released()
        => Directory.GetFiles(TeachingFixtures.RepoFile("tests", "BruceEDR.Tests", "ReleasedConfigs"), "*.json");

    [Theory]
    [MemberData(nameof(Texts))]
    public void A_save_that_changes_nothing_leaves_the_file_byte_for_byte(string text)
    {
        string lf = text.Replace("\r\n", "\n");
        foreach (string lines in new[] { lf, lf.Replace("\n", "\r\n"), lf.Replace("  ", "\t") })
        foreach (var encoding in new Encoding[] { new UTF8Encoding(false), new UTF8Encoding(true), Encoding.Unicode })
        {
            File.WriteAllText(_path, lines, encoding);
            byte[] before = File.ReadAllBytes(_path);
            var cfg = ConfigLoader.Load(_path);
            ConfigLoader.Save(cfg, _path);
            Assert.Equal(before, File.ReadAllBytes(_path));
            Assert.Equal("", cfg.SaveNote);
        }
    }

    [Theory]
    [MemberData(nameof(Texts))]
    public void A_change_is_written_into_any_file_and_undoing_it_loads_the_same_settings(string text)
    {
        string lf = text.Replace("\r\n", "\n");
        foreach (string lines in new[] { lf, lf.Replace("\n", "\r\n"), lf.Replace("  ", "\t") })
        foreach (var encoding in new Encoding[] { new UTF8Encoding(false), new UTF8Encoding(true), Encoding.Unicode })
        {
            File.WriteAllText(_path, lines, encoding);
            var cfg = ConfigLoader.Load(_path);
            string mode = cfg.Response.Mode;
            cfg.Response.Mode = mode == ResponseModes.Enforce ? ResponseModes.Monitor : ResponseModes.Enforce;
            cfg.Telemetry.Syslog.Host = "log.example.com";
            cfg.Watchlist.Entries = cfg.Watchlist.Entries.Where(e => e is not null)
                .Prepend(new WatchlistEntryConfig { Match = "path", Value = @"C:\Program Files\A\a.exe", Action = "allow" }).ToArray();
            string wanted = System.Text.Json.JsonSerializer.Serialize(cfg);
            ConfigLoader.Save(cfg, _path);

            Assert.Equal("", cfg.SaveNote);                                   // in place
            Assert.Equal(wanted, System.Text.Json.JsonSerializer.Serialize(ConfigLoader.Load(_path)));
            byte[] after = File.ReadAllBytes(_path);
            Assert.True(after.AsSpan().StartsWith(encoding.Preamble));
            string now = File.ReadAllText(_path);
            if (lines.Contains('\n')) Assert.Equal(lines.Contains("\r\n"), now.Contains("\r\n"));
            if (lines.Contains("\r\n")) Assert.DoesNotContain("\n", now.Replace("\r\n", ""));
            foreach (string comment in lines.Split('\n').Where(l => l.Contains("//")))
                Assert.Contains(comment[comment.IndexOf("//", StringComparison.Ordinal)..].TrimEnd('\r'), now);
        }
    }

    [Fact]
    public void Only_the_value_that_changed_differs()
    {
        var (text, note) = Edit(Commented, c => c.Response.Mode = ResponseModes.Monitor);
        Assert.Equal(Commented.Replace("\"Enforce\"", "\"monitor\""), text);
        Assert.Equal("", note);
    }

    [Fact]
    public void A_new_setting_goes_into_its_section_the_way_the_file_is_written()
    {
        var (text, _) = Edit(Commented, c => { c.Response.UseEncryptedVault = !c.Response.UseEncryptedVault; c.Detection.WarnThreshold = 45; });
        string vault = new BruceConfig().Response.UseEncryptedVault ? "false" : "true";
        string nl = Commented.Contains("\r\n") ? "\r\n" : "\n";
        Assert.Contains("\"ticket\": 1204,     // no such setting" + nl + "    \"useEncryptedVault\": " + vault + nl + "  },", text);
        Assert.Contains("\"detection\": {" + nl + "    \"warnThreshold\": 45" + nl + "  }", text);     // and nothing that is at its default

        Assert.Equal("{\"response\":{\"mode\":\"enforce\"}}", Edit("{\"response\":{\"mode\":\"monitor\"}}", c => c.Response.Mode = "enforce").Text);
        Assert.Equal("{\n\t\"Response\": {\n\t\t\"Mode\": \"enforce\"\n\t}\n}",
            Edit("{\n\t\"Response\": {\n\t}\n}", c => c.Response.Mode = "enforce").Text.Replace("\"mode\"", "\"Mode\""));
    }

    [Fact]
    public void List_entries_keep_their_comments_and_a_new_entry_takes_over_none()
    {
        var (text, note) = Edit(Commented, c =>
        {
            var e = c.Watchlist.Entries;
            e[0].Action = "quarantine";                                                          // the same entry, changed
            c.Watchlist.Entries = new[] { new WatchlistEntryConfig { Match = "name", Value = "newtool", Action = "warn" }, e[0] };   // the second one is gone
            c.Allowlist.Publishers = new[] { "Microsoft Windows", "Another" };                   // the first one is gone
        });
        Assert.Equal("", note);
        Assert.Contains("{ \"match\": \"name\", \"value\": \"badtool\", \"action\": \"quarantine\", \"ref\": \"IR-1\" }, // still seen", text);
        Assert.True(text.IndexOf("newtool", StringComparison.Ordinal) < text.IndexOf("From the March incident", StringComparison.Ordinal));
        Assert.DoesNotContain("Remote help", text);
        Assert.DoesNotContain("builds the till", text);
        Assert.Contains("--- ours", text);                                                       // about the list, not about its first entry
        Assert.Contains("more to come", text);
        Assert.Equal(new[] { "newtool", "badtool" }, ConfigLoader.Load(_path).Watchlist.Entries.Select(e => e.Value));

        // Another program in the place of the first: nothing said about the first may stand beside it.
        (text, _) = Edit(Commented, c => c.Watchlist.Entries[0].Value = "othertool");
        Assert.DoesNotContain("March incident", text);
        Assert.DoesNotContain("IR-1", text);
        Assert.Contains("Remote help", text);

        (text, _) = Edit(Commented, c => c.Watchlist.Entries = Array.Empty<WatchlistEntryConfig>());
        Assert.Contains("\"entries\": []", text);
    }

    [Fact]
    public void Of_two_entries_for_one_name_the_one_that_stays_keeps_its_own_comment()
    {
        const string two = "{ \"watchlist\": { \"entries\": [\n" +
            "  /* ticket 1 */ { \"match\": \"name\", \"value\": \"a\", \"action\": \"warn\", \"_ref\": 1 },\n" +
            "  /* ticket 2 */ { \"match\": \"name\", \"value\": \"a\", \"action\": \"quarantine\", \"_ref\": 2 } ] } }";
        var (text, _) = Edit(two, c => { c.Watchlist.Entries[1].Enabled = false; c.Watchlist.Entries = new[] { c.Watchlist.Entries[1] }; });
        Assert.Contains("/* ticket 2 */ { \"match\": \"name\", \"value\": \"a\", \"action\": \"quarantine\", \"_ref\": 2, \"enabled\": false }", text);
        Assert.DoesNotContain("ticket 1", text);

        (text, _) = Edit(two, c => { foreach (var e in c.Watchlist.Entries) e.Enabled = false; });      // both changed: each keeps its own
        Assert.Matches("ticket 1 .*\"_ref\": 1, \"enabled\": false", text);
        Assert.Matches("ticket 2 .*\"_ref\": 2, \"enabled\": false", text);

        // As much like the one as like the other: nobody can say whose comment it is, so it gets none.
        (text, _) = Edit(two, c => { c.Watchlist.Entries[1].Action = "allow"; c.Watchlist.Entries = new[] { c.Watchlist.Entries[1] }; });
        Assert.DoesNotContain("ticket", text);
        Assert.DoesNotContain("_ref", text);
        Assert.Equal("allow", Assert.Single(ConfigLoader.Load(_path).Watchlist.Entries).Action);
    }

    [Theory]
    [InlineData("{ \"watchlist\": { \"entries\": [ // none yet\n ] } }", "// none yet")]
    [InlineData("{ \"watchlist\": { \"entries\": [ /* none */ ] } }", "/* none */")]
    [InlineData("{ // top\n \"_n\": [1,2,], // last\n // foot\n}", "// foot")]
    [InlineData("{ \"_a\": 1 // a\n , \"_b\": 2 // b\n}", "// b")]
    [InlineData("{ \"_a\": \"// no , comment /*\" /* one */ , /* two */ \"_b\": 2 /* three */ }", "/* three */")]
    [InlineData("{ \"//\": \"first\", \"//\": \"second\" }", "\"second\"")]
    public void Comments_in_odd_places_survive(string text, string kept)
    {
        var (after, note) = Edit(text, c =>
        {
            c.Response.Mode = ResponseModes.Enforce;
            c.Watchlist.Entries = new[] { new WatchlistEntryConfig { Value = "one", Action = "warn" }, new WatchlistEntryConfig { Value = "two", Action = "warn" } };
        });
        Assert.Equal("", note);
        Assert.Contains(kept, after);
        Assert.Equal(2, ConfigLoader.Load(_path).Watchlist.Entries.Length);
        Assert.True(ConfigLoader.Load(_path).Response.IsEnforcing);
    }

    [Fact]
    public void A_setting_written_twice_makes_the_save_write_the_file_anew_and_say_so()
    {
        const string twice = "{ // note\n \"response\": { \"mode\": \"enforce\", \"Mode\": \"monitor\" } }";
        Assert.Equal(twice, Edit(twice).Text);                                       // nothing to change, nothing to guess
        var (text, note) = Edit(twice, c => c.Response.Mode = ResponseModes.Enforce);
        Assert.DoesNotContain("// note", text);
        Assert.True(ConfigLoader.Load(_path).Response.IsEnforcing);
        Assert.Contains("comments", note);
        Assert.Contains("are gone", note);

        // A name that looks mistyped is not dropped that way: the save is refused, and the file stays.
        string typo = twice.Replace("// note\n", "// note\n \"detecton\": {},");
        File.WriteAllText(_path, typo);
        var cfg = ConfigLoader.Load(_path);
        cfg.Response.Mode = ResponseModes.Enforce;
        Assert.Contains("detecton", Assert.Throws<InvalidOperationException>(() => ConfigLoader.Save(cfg, _path)).Message);
        Assert.Equal(typo, File.ReadAllText(_path));
    }

    [Fact]
    public void An_empty_file_is_written_whole_and_text_that_is_no_config_is_replaced_with_a_word()
    {
        foreach (string empty in new[] { "", " \r\n" })
        {
            File.WriteAllText(_path, empty);
            var cfg = new BruceConfig();
            ConfigLoader.Save(cfg, _path);
            Assert.Equal("", cfg.SaveNote);
            Assert.Empty(ConfigLoader.Load(_path).Issues);
        }
        File.WriteAllText(_path, "{ \"response\": ");
        var over = new BruceConfig();
        ConfigLoader.Save(over, _path);
        Assert.Contains("written anew", over.SaveNote);
        Assert.Empty(ConfigLoader.Load(_path).Issues);

        // Bytes that are no text would be written back as something else.
        File.WriteAllBytes(_path, Encoding.UTF8.GetBytes("{ // caf").Append((byte)0xE9).Concat(Encoding.UTF8.GetBytes("\n}")).ToArray());
        over = ConfigLoader.Load(_path);
        over.Response.Mode = ResponseModes.Enforce;
        ConfigLoader.Save(over, _path);
        Assert.Contains("written anew", over.SaveNote);
        Assert.True(ConfigLoader.Load(_path).Response.IsEnforcing);
    }

    [Fact]
    public void A_value_the_loader_had_to_replace_is_corrected_so_the_engine_takes_the_file()
    {
        // "Set up again" may save over these: the engine refuses the whole file while the typed value is in it.
        var (text, note) = Edit("{ // note\n \"response\": { \"mode\": \"enforse\" }, \"detection\": { \"profile\": \"Neutral\", \"warnThreshold\": 5000 } }");
        Assert.Contains("\"mode\": \"monitor\"", text);
        Assert.Contains("\"warnThreshold\": 999", text);
        Assert.Contains("\"Neutral\"", text);                    // means the same, stays as typed
        Assert.Contains("// note", text);
        Assert.Equal("", note);
        Assert.True(ConfigLoader.TryLoad(_path, out _));

        (text, _) = Edit("{ // note\n \"watchlist\": { \"entries\": [ { \"value\": \"a\", \"action\": \"score\", \"score\": 900 } ] } }");
        Assert.Contains("\"score\": 100", text);
        Assert.Contains("// note", text);
        Assert.True(ConfigLoader.TryLoad(_path, out _));
    }

    [Fact]
    public void A_name_that_is_probably_a_typo_stays_and_is_named_without_its_value()
    {
        var (text, note) = Edit("{ \"response\": { \"mdoe\": \"hunter-two\", \"note\": \"mine\" } }", c => c.Response.Mode = ResponseModes.Enforce);
        Assert.Contains("\"mdoe\": \"hunter-two\"", text);
        Assert.Contains("'response.mdoe'", note);
        Assert.Contains("no effect", note);
        Assert.DoesNotContain("hunter-two", note);
        Assert.DoesNotContain("note'", note);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void A_watchlist_of_thousands_is_changed_in_place_and_in_time(bool oneLine)
    {
        string gap = oneLine ? " " : "\n      ";
        string entries = string.Join(",", Enumerable.Range(0, 20000).Select(i =>
            $"{gap}{{ \"match\": \"name\", \"value\": \"tool{i}\", \"action\": \"warn\", \"ref\": {i} }}{(oneLine ? $" /* c{i} */" : "")}"));
        var clock = Stopwatch.StartNew();
        var (text, note) = Edit("{ \"watchlist\": { \"entries\": [" + entries + " ] } }", c =>
        {
            foreach (var e in c.Watchlist.Entries) e.Enabled = false;
            c.Watchlist.Entries = c.Watchlist.Entries.Reverse().ToArray();
        });
        Assert.Equal("", note);
        Assert.Contains("\"ref\": 19999", text);
        Assert.Equal(20000, ConfigLoader.Load(_path).Watchlist.Entries.Count(e => !e.Enabled));
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(60), clock.Elapsed.ToString());      // quadratic work took minutes
    }

    [Fact]
    public void Two_exceptions_that_differ_in_their_folder_only_keep_their_own_comments()
    {
        const string text = """
            {
              "detection": {
                "exceptions": [
                  // work profile
                  { "rule": "credential-stores", "path": "C:\\Program Files\\Chromium\\chrome.exe", "folder": "D:\\Profiles\\Work", "note": "a" },
                  // test profile
                  { "rule": "credential-stores", "path": "C:\\Program Files\\Chromium\\chrome.exe", "folder": "D:\\Profiles\\Test", "note": "b" }
                ]
              }
            }
            """;
        var (after, note) = Edit(text, c => { c.Detection.Exceptions[1].Note = "changed"; c.Detection.Exceptions = new[] { c.Detection.Exceptions[1] }; });

        Assert.Equal("", note);
        Assert.Contains("// test profile", after);
        Assert.DoesNotContain("work profile", after);
        Assert.Equal("changed", Assert.Single(ConfigLoader.Load(_path).Detection.Exceptions).Note);
    }

    [Fact]
    public void A_file_over_the_size_limit_is_written_whole()
    {
        var (text, note) = Edit("{ \"_pad\": \"" + new string('x', ConfigPatch.MaxBytes) + "\" }", c => c.Response.Mode = ResponseModes.Enforce);
        Assert.Contains("written anew", note);
        Assert.True(text.Length < 100_000);
    }
}
