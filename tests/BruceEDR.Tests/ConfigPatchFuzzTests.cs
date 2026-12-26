using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using BruceEDR.Configuration;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// Saves random changes into random config files (key case, order, comments that look like JSON, unknown keys, line ends, encodings). The
/// seeds are fixed, so a failure names a file that can be made again.
/// </summary>
public sealed class ConfigPatchFuzzTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bruce-patchfuzz-" + Guid.NewGuid().ToString("N"));
    private string File1 => Path.Combine(_dir, "a.json");
    private string File2 => Path.Combine(_dir, "b.json");

    public ConfigPatchFuzzTests() => Directory.CreateDirectory(_dir);
    public void Dispose() { try { Directory.Delete(_dir, true); } catch { } }

    /// <summary>
    /// What <see cref="ConfigLoader.Save"/> writes, without its flush and swap, which take most of the time. Returns what the person is told.
    /// </summary>
    private static string Save(BruceConfig config, string path)
    {
        config.ClampAndValidate();
        var (content, note) = ConfigLoader.Content(config, File.Exists(path) ? File.ReadAllBytes(path) : null, "a.json");
        File.WriteAllBytes(path, content);
        return note;
    }

    private static string Text(BruceConfig c) => JsonSerializer.Serialize(c);

    /// <summary>Writes a config the way an untidy person might. <see cref="Marks"/> are the comments and unknown keys outside list entries.</summary>
    private sealed class Writer
    {
        public readonly Random R;
        public readonly List<string> Marks = new();
        private readonly string _nl;
        private readonly bool _oneLine;
        private int _n;

        public Writer(int seed) { R = new Random(seed); _nl = R.Next(2) == 0 ? "\n" : "\r\n"; _oneLine = R.Next(5) == 0; }

        public bool Chance(int percent) => R.Next(100) < percent;

        private string Space() => R.Next(6) switch
        {
            0 => "", 1 => " ", 2 => "\t", 3 => "  ",
            4 => _oneLine ? " " : _nl + new string(' ', R.Next(8)),
            _ => _oneLine ? "" : _nl + "\t",
        };

        private string Mark(string kind, bool track)
        {
            string mark = kind + ++_n + "_";
            if (track) Marks.Add(mark);
            return mark;
        }

        private string Comment(bool track)
        {
            string body = Mark("c", track) + (R.Next(4) switch { 0 => " \"mode\": \"enforce\",", 1 => " } ] , {", 2 => " caf\u00e9 \u4e2d //", _ => "" });
            return !_oneLine && Chance(50) ? "//" + body + _nl : "/*" + body + (!_oneLine && Chance(20) ? _nl + " * more" + _nl : "") + "*/";
        }

        public string Between(bool track, int percent = 18)
        {
            string s = Space();
            while (Chance(percent)) s += Comment(track) + Space();
            return s;
        }

        private string Key(string name) => R.Next(8) switch
        {
            0 => name.ToUpperInvariant(), 1 => name, 2 => name.ToLowerInvariant(),
            3 => "\\u" + ((int)name[0]).ToString("x4") + name[1..],
            _ => JsonNamingPolicy.CamelCase.ConvertName(name),
        };

        private string Unknown(bool track) => "\"" + Mark("_u", track) + "\"" + Space() + ":" + (R.Next(5) switch
        {
            0 => "1e5", 1 => "\"a // b /* c\"", 2 => "{\"mode\":\"x\",\"mode\":\"y\"}", 3 => "[1,[2,{\"a\":null}],]", _ => "null",
        });

        public string Write(JsonNode? node, bool track, int leftOut)
        {
            if (node is JsonObject o)
            {
                var items = o.Where(_ => !Chance(leftOut)).OrderBy(_ => R.Next())
                    .Select(p => "\"" + Key(p.Key) + "\"" + Space() + ":" + Between(track, 5) + Write(p.Value, track, leftOut)).ToList();
                while (Chance(25)) items.Insert(R.Next(items.Count + 1), Unknown(track));
                return Join('{', items, '}', track);
            }
            return node is JsonArray a ? Join('[', a.Select(Entry).ToList(), ']', false) : node?.ToJsonString() ?? "null";
        }

        /// <summary>A list entry with a comment before it, one inside it and an unknown key, which all name it.</summary>
        private string Entry(JsonNode? node)
        {
            string body = Write(node, false, 0);
            if (Name(node as JsonObject) is not { } name) return body;
            return $"/*lead:{name}*/ {{ /*in:{name}*/ \"_ref\": \"{name}\"{(body.TrimEnd('}').Trim() == "{" ? "" : ",")}{body[1..]}";
        }

        private string Join(char open, List<string> items, char close, bool track)
        {
            string Gap(int percent) => open == '[' ? Space() : Between(track, percent);
            var text = new StringBuilder().Append(open);
            for (int i = 0; i < items.Count; i++)
            {
                text.Append(Gap(18)).Append(items[i]).Append(open == '[' ? "" : Gap(6));
                if (i < items.Count - 1 || Chance(25)) text.Append(',');
            }
            return text.Append(Gap(18)).Append(close).ToString();
        }
    }

    /// <summary>What names a list entry, or null for a scan of steps and plain words.</summary>
    private static string? Name(JsonObject? entry)
        => entry is null || entry.ContainsKey("AfterSeconds") ? null : (entry["Value"] ?? entry["Id"] ?? entry["Image"] ?? entry["Path"])?.ToString();

    private static string Fresh(Random r, string start) => start + r.Next(1_000_000_000);
    private static WatchlistEntryConfig Watch(Random r) => new()
    {
        Value = Fresh(r, "v"), Match = r.Next(2) == 0 ? "name" : "path", Action = r.Next(2) == 0 ? "allow" : "score", Score = r.Next(100),
        Techniques = r.Next(2) == 0 ? new[] { "T1003" } : Array.Empty<string>(), Note = r.Next(3) == 0 ? "a \" \\ // /* \u2028 \u00e9" : "",
    };
    private static DetectionExceptionConfig Exempt(Random r) => new() { Rule = "rule" + r.Next(3), Path = Fresh(r, "C:/p"), Signer = "S" };
    private static ScoutRuleConfig Rule(Random r) => new()
    {
        Id = Fresh(r, "r"), Names = new[] { "x.exe" },
        Steps = new[] { new ScoutStepConfig { Id = "s1", Action = "Log" }, new ScoutStepConfig { Id = "s2", Action = "Notify", Message = "m" } },
    };
    private static T[] Some<T>(Random r, int below, Func<Random, T> make) => Enumerable.Range(0, r.Next(below)).Select(_ => make(r)).ToArray();

    private static JsonNode Config(Random r)
    {
        var c = new BruceConfig();
        c.Watchlist.Entries = Some(r, 6, Watch);
        c.Detection.Exceptions = Some(r, 4, Exempt);
        c.Detection.KernelTrustedImages = Some(r, 3, x => new KernelTrustedImageConfig { Image = Fresh(x, "C:/i"), Stores = new[] { "a", "b" } });
        c.Scout.Rules = Some(r, 4, Rule);
        c.Allowlist.Publishers = Some(r, 5, x => Fresh(x, "Pub ")).Append("Pub").ToArray();
        c.Response.Mode = r.Next(2) == 0 ? ResponseModes.Enforce : ResponseModes.Monitor;
        c.ClampAndValidate();
        return JsonSerializer.SerializeToNode(c)!;
    }

    private static void Change(BruceConfig c, Random r, HashSet<string> gone)
    {
        c.Detection.Exceptions ??= Array.Empty<DetectionExceptionConfig>();
        T[] Drop<T>(T[] list, Func<T, string> name)
        {
            if (list.Length == 0) return list;
            int at = r.Next(list.Length);
            gone.Add(name(list[at]));
            return list.Where((_, i) => i != at).ToArray();
        }
        for (int n = 1 + r.Next(6); n > 0; n--)
            switch (r.Next(15))
            {
                case 0: c.Response.Mode = c.Response.IsEnforcing ? ResponseModes.Monitor : ResponseModes.Enforce; break;
                case 1: c.Detection.WarnThreshold = r.Next(1, 60); c.Detection.QuarantineThreshold = r.Next(61, 300); break;
                case 2: c.Detection.KernelBlocking = !c.Detection.KernelBlocking; break;
                case 3: c.Allowlist.Publishers = c.Allowlist.Publishers.OrderBy(_ => r.Next()).Skip(r.Next(2)).Append(Fresh(r, "New \"\\\u00fc")).ToArray(); break;
                case 4: c.Watchlist.Entries = Drop(c.Watchlist.Entries, e => e.Value); break;
                case 5: c.Watchlist.Entries = c.Watchlist.Entries.Append(Watch(r)).OrderBy(_ => r.Next()).ToArray(); break;
                case 6: foreach (var e in c.Watchlist.Entries) if (r.Next(2) == 0) { e.Action = "quarantine"; e.Enabled = !e.Enabled; } break;
                case 7: c.Detection.Exceptions = c.Detection.Exceptions.Prepend(Exempt(r)).ToArray(); break;
                case 8: c.Detection.Exceptions = Drop(c.Detection.Exceptions, e => e.Path); break;
                case 9: foreach (var e in c.Detection.Exceptions) e.Note = "n\n" + r.Next(); break;
                case 10: c.Scout.Rules = c.Scout.Rules.Append(Rule(r)).Reverse().ToArray(); break;
                case 11: foreach (var x in c.Scout.Rules) { x.Steps = x.Steps.Reverse().Append(new ScoutStepConfig { Id = "s3", Action = "Kill" }).ToArray(); x.Names = Array.Empty<string>(); } break;
                case 12: c.Telemetry.Syslog.Host = "h // " + r.Next(); break;
                case 13: c.Telemetry.Webhook.Headers = new[] { new WebhookHeaderConfig() }; break;
                case 14: c.Api.Studio.MaxRequestsPerSecond = r.NextDouble() * 50 + 0.2; break;
            }
    }

    [Fact]
    public void Any_change_to_any_file_loads_as_saved_and_keeps_every_comment_with_what_it_is_about()
    {
        for (int seed = 0; seed < 150; seed++)
        {
            var w = new Writer(seed);
            string text = w.Between(true) + w.Write(Config(w.R), true, w.R.Next(4) * 25) + w.Between(true);
            Encoding encoding = w.R.Next(4) switch { 0 => new UTF8Encoding(true), 1 => Encoding.Unicode, 2 => Encoding.BigEndianUnicode, _ => new UTF8Encoding(false) };
            File.WriteAllText(File1, text, encoding);
            byte[] before = File.ReadAllBytes(File1);
            Save(ConfigLoader.Load(File1), File1);
            Assert.True(before.AsSpan().SequenceEqual(File.ReadAllBytes(File1)), $"seed {seed}: a save without a change changed the file");

            var cfg = ConfigLoader.Load(File1);
            var gone = new HashSet<string>();
            Change(cfg, w.R, gone);
            string note = Save(cfg, File1);
            Assert.True(note.Length == 0, $"seed {seed}: {note}");
            Assert.True(Text(cfg) == Text(ConfigLoader.Load(File1)), $"seed {seed}: other settings are loaded than were saved");

            string after = File.ReadAllText(File1);
            // Outside the lists everything is there once, in the order it had.
            var places = w.Marks.OrderBy(m => text.IndexOf(m, StringComparison.Ordinal)).Select(m => after.IndexOf(m, StringComparison.Ordinal)).ToArray();
            Assert.True(places.All(p => p >= 0) && places.SequenceEqual(places.OrderBy(p => p))
                        && w.Marks.All(m => after.IndexOf(m, StringComparison.Ordinal) == after.LastIndexOf(m, StringComparison.Ordinal)), $"seed {seed}: comments lost, doubled or moved");
            // In the lists, what was said about an entry is still beside it, and gone with it.
            var file = JsonNode.Parse(after, new JsonNodeOptions { PropertyNameCaseInsensitive = true },
                new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true })!;
            foreach (var entry in new[] { file["watchlist"]?["entries"], file["detection"]?["exceptions"], file["scout"]?["rules"], file["detection"]?["kernelTrustedImages"] }
                         .OfType<JsonArray>().SelectMany(l => l).OfType<JsonObject>())
                Assert.True(text.Contains("/*in:" + Name(entry) + "*/") ? entry["_ref"]?.ToString() == Name(entry) : entry["_ref"] is null, $"seed {seed}: {Name(entry)} has another entry's key");
            Assert.All(Regex.Matches(after, @"/\*lead:(.*?)\*/\s*\{ /\*in:(.*?)\*/").Cast<Match>(), m => Assert.True(m.Groups[1].Value == m.Groups[2].Value, $"seed {seed}: comment beside another entry"));
            Assert.DoesNotContain(gone, name => after.Contains("lead:" + name + "*/"));
        }
    }

    [Fact]
    public void A_broken_file_is_saved_as_a_whole_write_would_save_it()
    {
        const string setting = "\"(\\w+)\"\\s*:\\s*(\"[^\"]*\"|\\d+|true|false|\\[ *\\])";
        int saved = 0;
        for (int seed = 1000; seed < 1100; seed++)
        {
            var w = new Writer(seed);
            string text = w.Write(Config(w.R), true, w.R.Next(4) * 25);
            for (int n = w.R.Next(1, 5); n > 0; n--)
            {
                var all = Regex.Matches(text, setting);
                if (all.Count == 0) break;
                var m = all[w.R.Next(all.Count)];
                string name = m.Groups[1].Value, value = m.Groups[2].Value;
                string put = w.R.Next(5) switch
                {
                    0 => $"\"{name}\": {value}, \"{name.ToUpperInvariant()}\": {value}",
                    1 when value[0] == '"' => $"\"{name}\": \"enforse\"",
                    2 when char.IsDigit(value[0]) => $"\"{name}\": 99999999",
                    3 when value[0] is '[' or '"' => $"\"{name}\": null",
                    _ => $"\"{name}x\": {value}",
                };
                text = text[..m.Index] + put + text[(m.Index + m.Length)..];
            }
            File.WriteAllText(File1, text);
            BruceConfig cfg;
            try { cfg = ConfigLoader.Load(File1); } catch (InvalidOperationException) { continue; }
            Change(cfg, w.R, new HashSet<string>());
            try { Save(cfg, File1); }
            catch (InvalidOperationException) { Assert.True(File.ReadAllText(File1) == text, $"seed {seed}: refused, but written"); continue; }
            saved++;
            File.Delete(File2);
            Save(cfg, File2);                       // no file there: written whole
            Assert.True(Text(ConfigLoader.Load(File1)) == Text(ConfigLoader.Load(File2)), $"seed {seed}: other settings are loaded");
            Assert.True(ConfigLoader.TryLoad(File1, out _) == ConfigLoader.TryLoad(File2, out _), $"seed {seed}: the engine takes the one and refuses the other");
        }
        Assert.True(saved > 25, $"only {saved} files were saved");
    }

    [Fact]
    public void One_changed_value_changes_nothing_else_in_the_text()
    {
        for (int seed = 2000; seed < 2060; seed++)
        {
            var w = new Writer(seed);
            string text = w.Between(true) + w.Write(Config(w.R), true, 0) + w.Between(true);
            File.WriteAllText(File1, text);
            var cfg = ConfigLoader.Load(File1);
            string old = $"\"{cfg.Response.Mode}\"";
            cfg.Response.Mode = cfg.Response.IsEnforcing ? ResponseModes.Monitor : ResponseModes.Enforce;
            Save(cfg, File1);
            string after = File.ReadAllText(File1), now = $"\"{cfg.Response.Mode}\"";
            int at = Enumerable.Range(0, text.Length).First(i => text[i] != after[i]) - 1;       // both words start with a quotation mark
            Assert.True(at >= 0 && text[..at] + now + text[(at + old.Length)..] == after, $"seed {seed}");
        }
    }
}
