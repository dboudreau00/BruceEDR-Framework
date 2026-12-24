using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using BruceEDR.Configuration;
using BruceEDR.Response;
using BruceEDR.Telemetry;
using Xunit;

namespace BruceEDR.Tests;

/// <summary>
/// The SIEM content under <c>integrations/siem/</c>, checked field by field against the generated samples
/// (<see cref="SiemSamplesTests"/>), which are what <c>Telemetry/Schemas.cs</c> really emits. None of these SIEMs is
/// installed where the tests run, so what is checked is everything that can be without one: that the content only
/// names fields that exist, that it covers the fields that are written, and that its regular expressions and
/// documents parse and do what they say on the samples.
/// </summary>
public class SiemContentTests
{
    private static string Read(params string[] parts)
        => File.ReadAllText(TeachingFixtures.RepoFile(new[] { "integrations", "siem" }.Concat(parts).ToArray())).Replace("\r\n", "\n");

    /// <summary>The property names of the native event, as the JSON spells them.</summary>
    private static readonly HashSet<string> NativeFields = typeof(BruceEvent).GetProperties().Select(p => p.Name).ToHashSet(StringComparer.Ordinal);

    /// <summary>Every path to a value in a JSON document: "process.parent.pid". Array elements share their array's path.</summary>
    private static void Paths(JsonElement e, string prefix, ISet<string> into)
    {
        switch (e.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var p in e.EnumerateObject()) Paths(p.Value, prefix.Length == 0 ? p.Name : prefix + "." + p.Name, into);
                break;
            case JsonValueKind.Array:
                if (e.GetArrayLength() == 0) into.Add(prefix);
                foreach (var item in e.EnumerateArray()) Paths(item, prefix, into);
                break;
            default:
                into.Add(prefix);
                break;
        }
    }

    private static HashSet<string> SamplePaths(string sample)
    {
        var paths = new HashSet<string>(StringComparer.Ordinal);
        foreach (var line in SiemSamplesTests.SampleLines(sample))
        {
            using var doc = JsonDocument.Parse(line);
            Paths(doc.RootElement, "", paths);
        }
        return paths;
    }

    // ===================================================================== CEF, parsed the way the formatter wrote it

    /// <summary>The extension keys and values of one CEF line, by the format's own rules: a value ends at the next " key=".</summary>
    private static Dictionary<string, string> CefExtensions(string line)
    {
        // Seven header fields, each ended by an unescaped pipe.
        int pipes = 0, i = 0;
        for (; i < line.Length && pipes < 7; i++)
        {
            if (line[i] == '\\') { i++; continue; }
            if (line[i] == '|') pipes++;
        }
        string ext = line[i..];
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        var keys = Regex.Matches(ext, @"(?:^| )([A-Za-z][A-Za-z0-9]*)=");
        for (int k = 0; k < keys.Count; k++)
        {
            // An '=' inside a value is escaped, so a key match preceded by a backslash-escaped '=' cannot happen;
            // the value runs to the start of the next key.
            int start = keys[k].Index + keys[k].Length;
            int end = k + 1 < keys.Count ? keys[k + 1].Index : ext.Length;
            result[keys[k].Groups[1].Value] = ext[start..end];
        }
        return result;
    }

    private static IEnumerable<string> CefLines => SiemSamplesTests.SampleLines("cef.log");

    // ===================================================================== Splunk

    private static Dictionary<string, Dictionary<string, string>> Conf(string text)
    {
        var stanzas = new Dictionary<string, Dictionary<string, string>>(StringComparer.Ordinal);
        Dictionary<string, string>? current = null;
        foreach (var raw in text.Split('\n'))
        {
            string line = raw.TrimEnd();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            if (line.StartsWith('[') && line.EndsWith(']')) { stanzas[line[1..^1]] = current = new(StringComparer.Ordinal); continue; }
            int eq = line.IndexOf(" = ", StringComparison.Ordinal);
            Assert.True(eq > 0 && current is not null, "not a 'key = value' line inside a stanza: " + line);
            current![line[..eq].Trim()] = line[(eq + 3)..];
        }
        return stanzas;
    }

    [Fact]
    public void Splunk_Props_Has_A_Stanza_For_Each_Sourcetype_The_Hec_Envelope_Sends()
    {
        var props = Conf(Read("splunk", "props.conf"));
        foreach (var format in EventFormatters.Names)
            Assert.True(props.ContainsKey(OutputSettings.HecSourcetype(new WebhookConfig(), format)),
                $"props.conf has no stanza for the sourcetype the envelope sends with format '{format}'");
        Assert.Equal(EventFormatters.Names.Count, props.Count);
    }

    [Theory]
    [InlineData("bruceedr:native", "native.jsonl")]
    [InlineData("bruceedr:ecs", "ecs.jsonl")]
    [InlineData("bruceedr:ocsf", "ocsf.jsonl")]
    [InlineData("bruceedr:cef", "cef.log")]
    [InlineData("bruceedr:cef", "syslog-cef.log")]
    public void Splunk_Finds_The_Event_Time_In_Every_Sample_Line(string sourcetype, string sample)
    {
        var stanza = Conf(Read("splunk", "props.conf"))[sourcetype];
        var prefix = new Regex(stanza["TIME_PREFIX"]);
        int lookahead = int.Parse(stanza["MAX_TIMESTAMP_LOOKAHEAD"]);
        string format = stanza["TIME_FORMAT"];
        var events = SiemSamplesTests.Events();
        var lines = SiemSamplesTests.SampleLines(sample);
        for (int i = 0; i < lines.Length; i++)
        {
            var m = prefix.Match(lines[i]);
            Assert.True(m.Success, $"{sample} line {i + 1}: TIME_PREFIX does not match");
            string text = lines[i].Substring(m.Index + m.Length, Math.Min(lookahead, lines[i].Length - m.Index - m.Length));
            // What Splunk reads there, by the stanza's own TIME_FORMAT: epoch milliseconds, or an ISO time.
            DateTime read = format.StartsWith("%s", StringComparison.Ordinal)
                ? DateTime.UnixEpoch.AddMilliseconds(long.Parse(text))
                : DateTime.Parse(text, null, System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal);
            var actual = events[i].TimeUtc;
            Assert.True(Math.Abs((read - actual).TotalSeconds) < 1, $"{sample} line {i + 1}: read {read:o}, the event is at {actual:o}");
        }
    }

    [Fact]
    public void Splunk_Field_Aliases_Only_Name_Fields_The_Formats_Write()
    {
        var props = Conf(Read("splunk", "props.conf"));
        var cefKeys = CefLines.SelectMany(l => CefExtensions(l).Keys).ToHashSet(StringComparer.Ordinal);
        var known = new Dictionary<string, ISet<string>>
        {
            ["bruceedr:native"] = NativeFields,
            ["bruceedr:ecs"] = SamplePaths("ecs.jsonl"),
            ["bruceedr:ocsf"] = SamplePaths("ocsf.jsonl"),
            ["bruceedr:cef"] = cefKeys,
        };
        foreach (var (sourcetype, fields) in known)
        {
            var alias = props[sourcetype].Single(kv => kv.Key.StartsWith("FIELDALIAS-", StringComparison.Ordinal)).Value;
            var pairs = Regex.Matches(alias, @"(\S+) AS (\S+)");
            Assert.True(pairs.Count >= 8, sourcetype + ": the alias line did not parse");
            foreach (Match p in pairs)
                Assert.True(fields.Contains(p.Groups[1].Value), $"{sourcetype}: FIELDALIAS names '{p.Groups[1].Value}', which the format does not write");
        }
    }

    [Fact]
    public void Splunk_Cef_Transforms_Recover_The_Header_And_Every_Extension_The_Formatter_Wrote()
    {
        var transforms = Conf(Read("splunk", "transforms.conf"));
        var header = new Regex(transforms["bruceedr_cef_header"]["REGEX"]);
        var extensions = new Regex(transforms["bruceedr_cef_extensions"]["REGEX"]);
        Assert.Equal("cef_extension", transforms["bruceedr_cef_extensions"]["SOURCE_KEY"]);
        Assert.EndsWith("cef_extension::$8", transforms["bruceedr_cef_header"]["FORMAT"]);

        var events = SiemSamplesTests.Events();
        foreach (var sample in new[] { "cef.log", "syslog-cef.log" })
        {
            var lines = SiemSamplesTests.SampleLines(sample);
            for (int i = 0; i < lines.Length; i++)
            {
                var h = header.Match(lines[i]);
                Assert.True(h.Success, $"{sample} line {i + 1}: the header expression does not match");
                Assert.Equal("0", h.Groups[1].Value);
                Assert.Equal(EventFormatters.VendorName, h.Groups[2].Value);
                Assert.Equal(EventFormatters.ProductName, h.Groups[3].Value);
                Assert.Equal(SiemSamplesTests.SampleVersion, h.Groups[4].Value);

                var expected = CefExtensions(lines[i]);
                var got = extensions.Matches(h.Groups[8].Value).ToDictionary(m => m.Groups[1].Value, m => m.Groups[2].Value, StringComparer.Ordinal);
                Assert.Equal(expected.Keys.OrderBy(k => k, StringComparer.Ordinal), got.Keys.OrderBy(k => k, StringComparer.Ordinal));
                foreach (var (key, value) in expected) Assert.Equal(value, got[key]);
                Assert.Equal(events[i].Score.ToString(), got["cn1"]);
            }
        }

        // The EVAL that turns the CEF severity back into a level agrees with the formatter for every level.
        string eval = Conf(Read("splunk", "props.conf"))["bruceedr:cef"]["EVAL-Level"];
        foreach (var (line, e) in CefLines.Zip(events))
        {
            string severity = header.Match(line).Groups[7].Value;
            if (e.Level == "ERROR") Assert.Equal("0", severity);
            else Assert.Contains($"cef_severity==\"{severity}\", \"{e.Level}\"", eval);
        }
    }

    [Fact]
    public void Splunk_Sample_Searches_Only_Name_Fields_That_Exist()
    {
        string doc = Read("splunk", "searches.md");
        int ecsAt = doc.IndexOf("## ECS format", StringComparison.Ordinal);
        Assert.True(ecsAt > 0);
        static IEnumerable<string> Blocks(string text) => Regex.Matches(text, @"```spl\n(.*?)```", RegexOptions.Singleline).Select(m => m.Groups[1].Value);

        // Native: every PascalCase word outside a quoted string is a field of the native event.
        var native = Blocks(doc[..ecsAt]).ToList();
        Assert.True(native.Count >= 6);
        foreach (var block in native)
            foreach (Match m in Regex.Matches(Regex.Replace(block, "\"[^\"]*\"", ""), @"\b[A-Z][a-z]+[A-Za-z0-9]*\b"))
                Assert.True(NativeFields.Contains(m.Value), $"searches.md (native) names '{m.Value}', which is not a field of the native event");

        // ECS: every dotted lower-case name is a path the ECS formatter writes.
        var ecsPaths = SamplePaths("ecs.jsonl");
        var ecs = Blocks(doc[ecsAt..]).ToList();
        Assert.True(ecs.Count >= 2);
        foreach (var block in ecs)
            foreach (Match m in Regex.Matches(block, @"(?<![\w:])[a-z_]+(?:\.[a-z_0-9]+)+"))
                Assert.True(ecsPaths.Contains(m.Value), $"searches.md (ECS) names '{m.Value}', which the ECS formatter does not write");
    }

    // ===================================================================== Elastic

    private static void MappedPaths(JsonElement properties, string prefix, IDictionary<string, string> into)
    {
        foreach (var p in properties.EnumerateObject())
        {
            string path = prefix.Length == 0 ? p.Name : prefix + "." + p.Name;
            if (p.Value.TryGetProperty("properties", out var nested)) MappedPaths(nested, path, into);
            else into[path] = p.Value.GetProperty("type").GetString()!;
        }
    }

    private static Dictionary<string, string> ElasticMappings(out JsonElement root)
    {
        root = JsonDocument.Parse(Read("elastic", "index-template.json")).RootElement;
        var mapped = new Dictionary<string, string>(StringComparer.Ordinal);
        MappedPaths(root.GetProperty("template").GetProperty("mappings").GetProperty("properties"), "", mapped);
        return mapped;
    }

    [Fact]
    public void The_Elastic_Template_Maps_Every_Field_The_Ecs_Formatter_Writes_With_A_Type_That_Fits()
    {
        var mapped = ElasticMappings(out _);
        var unmapped = SamplePaths("ecs.jsonl").Where(p => !mapped.ContainsKey(p)).OrderBy(p => p, StringComparer.Ordinal).ToList();
        Assert.True(unmapped.Count == 0, "index-template.json does not map: " + string.Join(", ", unmapped));

        // The values in the samples fit the mapped types: a number is not mapped as a keyword, a date parses, an ip is one.
        foreach (var line in SiemSamplesTests.SampleLines("ecs.jsonl"))
        {
            using var doc = JsonDocument.Parse(line);
            Check(doc.RootElement, "");
        }
        void Check(JsonElement e, string path)
        {
            if (e.ValueKind == JsonValueKind.Object) { foreach (var p in e.EnumerateObject()) Check(p.Value, path.Length == 0 ? p.Name : path + "." + p.Name); return; }
            if (e.ValueKind == JsonValueKind.Array) { foreach (var item in e.EnumerateArray()) Check(item, path); return; }
            string type = mapped[path];
            switch (type)
            {
                case "long": Assert.True(e.ValueKind == JsonValueKind.Number && e.TryGetInt64(out _), $"{path}: mapped long, value {e}"); break;
                case "float": Assert.True(e.ValueKind == JsonValueKind.Number, $"{path}: mapped float, value {e}"); break;
                case "date": Assert.True(DateTime.TryParse(e.GetString(), out _), $"{path}: mapped date, value {e}"); break;
                case "ip": Assert.True(System.Net.IPAddress.TryParse(e.GetString(), out _), $"{path}: mapped ip, value {e}"); break;
                default: Assert.True(e.ValueKind == JsonValueKind.String, $"{path}: mapped {type}, value {e}"); break;
            }
        }
    }

    [Fact]
    public void The_Elastic_Template_And_Pipeline_Agree_With_Each_Other_And_With_The_Formatter()
    {
        var mapped = ElasticMappings(out var template);
        Assert.True(template.GetProperty("data_stream").ValueKind == JsonValueKind.Object);
        // Above the built-in logs-*-* template (100) and Fleet's (up to 200), as the Elastic documentation asks.
        Assert.True(template.GetProperty("priority").GetInt32() > 200);

        // The data stream name carries the dataset the formatter writes in event.dataset.
        string dataset = JsonDocument.Parse(SiemSamplesTests.SampleLines("ecs.jsonl")[0]).RootElement.GetProperty("event").GetProperty("dataset").GetString()!;
        Assert.Equal($"logs-{dataset}-*", template.GetProperty("index_patterns")[0].GetString());
        Assert.Equal(EcsFormatter.EcsVersion, template.GetProperty("_meta").GetProperty("ecs_version").GetString());

        string pipelineName = template.GetProperty("template").GetProperty("settings").GetProperty("index.default_pipeline").GetString()!;
        Assert.Equal("logs-" + dataset, pipelineName);

        var pipeline = JsonDocument.Parse(Read("elastic", "ingest-pipeline.json")).RootElement;
        foreach (var processor in pipeline.GetProperty("processors").EnumerateArray().Concat(pipeline.GetProperty("on_failure").EnumerateArray()))
        {
            var body = processor.EnumerateObject().Single().Value;
            string field = body.GetProperty("field").GetString()!;
            string written = body.TryGetProperty("target_field", out var target) ? target.GetString()! : field;
            Assert.True(mapped.ContainsKey(field), $"the pipeline reads or sets '{field}', which the template does not map");
            Assert.True(mapped.Keys.Any(k => k == written || k.StartsWith(written + ".", StringComparison.Ordinal)),
                $"the pipeline writes '{written}', which the template does not map");
        }

        // The docs, the Filebeat input and the template all name the same data stream and pipeline.
        string filebeat = Read("elastic", "filebeat.yml");
        Assert.Contains($"index: \"logs-{dataset}-default\"", filebeat);
        Assert.Contains("ndjson:", filebeat);
        string siem = DocsExampleTests.Read("docs/SIEM.md");
        Assert.Contains($"_index_template/logs-{dataset}", siem);
        Assert.Contains($"_ingest/pipeline/{pipelineName}", siem);
        Assert.Contains($"/logs-{dataset}-default/_doc", siem);
    }

    [Fact]
    public void The_Kibana_Queries_Only_Name_Fields_The_Ecs_Formatter_Writes()
    {
        var paths = SamplePaths("ecs.jsonl");
        var blocks = Regex.Matches(Read("elastic", "queries.md"), @"```text\n(.*?)```", RegexOptions.Singleline).Select(m => m.Groups[1].Value).ToList();
        Assert.True(blocks.Count >= 5);
        foreach (var block in blocks)
            foreach (Match m in Regex.Matches(block, @"([a-z_]+(?:\.[a-z_0-9]+)+) :"))
                Assert.True(paths.Contains(m.Groups[1].Value), $"queries.md names '{m.Groups[1].Value}', which the ECS formatter does not write");
    }

    // ===================================================================== Microsoft Sentinel

    /// <summary>
    /// CEF key to CommonSecurityLog column, from Microsoft's "CEF and CommonSecurityLog field mapping", for exactly
    /// the keys BruceEDR's CEF formatter writes.
    /// </summary>
    private static readonly Dictionary<string, string> CommonSecurityLogColumn = new(StringComparer.Ordinal)
    {
        ["rt"] = "ReceiptTime", ["dvchost"] = "DeviceName", ["suser"] = "SourceUserName", ["spid"] = "SourceProcessId",
        ["sproc"] = "SourceProcessName", ["filePath"] = "FilePath", ["fname"] = "FileName", ["fileHash"] = "FileHash",
        ["dst"] = "DestinationIP", ["dpt"] = "DestinationPort", ["act"] = "DeviceAction", ["cat"] = "DeviceEventCategory",
        ["msg"] = "Message", ["cn1"] = "DeviceCustomNumber1", ["cn1Label"] = "DeviceCustomNumber1Label",
        ["cn2"] = "DeviceCustomNumber2", ["cn2Label"] = "DeviceCustomNumber2Label",
        ["cs1"] = "DeviceCustomString1", ["cs1Label"] = "DeviceCustomString1Label", ["cs2"] = "DeviceCustomString2", ["cs2Label"] = "DeviceCustomString2Label",
        ["cs3"] = "DeviceCustomString3", ["cs3Label"] = "DeviceCustomString3Label", ["cs4"] = "DeviceCustomString4", ["cs4Label"] = "DeviceCustomString4Label",
        ["cs5"] = "DeviceCustomString5", ["cs5Label"] = "DeviceCustomString5Label", ["cs6"] = "DeviceCustomString6", ["cs6Label"] = "DeviceCustomString6Label",
        ["flexString1"] = "FlexString1", ["flexString1Label"] = "FlexString1Label",
    };

    [Fact]
    public void The_Sentinel_Parser_Reads_Every_Cef_Key_The_Formatter_Writes_From_The_Column_Microsoft_Maps_It_To()
    {
        string parser = Read("sentinel", "BruceEDR-parser.kql");
        var written = CefLines.Select(CefExtensions).ToList();
        var keys = written.SelectMany(d => d.Keys).ToHashSet(StringComparer.Ordinal);

        var unknown = keys.Where(k => !CommonSecurityLogColumn.ContainsKey(k)).ToList();
        Assert.True(unknown.Count == 0, "the CEF formatter writes keys this test has no CommonSecurityLog column for: " + string.Join(", ", unknown) +
                                        ". Look them up in Microsoft's CEF field mapping, then add them here and to the parser.");

        foreach (var key in keys.Where(k => !k.EndsWith("Label", StringComparison.Ordinal)))
            Assert.True(Regex.IsMatch(parser, @"\b" + CommonSecurityLogColumn[key] + @"\b"),
                $"BruceEDR-parser.kql never reads {CommonSecurityLogColumn[key]} (CEF key {key})");

        // Each custom slot is read under the label the formatter gave it, so a renumbered slot fails here.
        foreach (var d in written)
            foreach (var (key, label) in d.Where(kv => kv.Key.EndsWith("Label", StringComparison.Ordinal)))
            {
                string column = CommonSecurityLogColumn[key[..^"Label".Length]];
                Assert.True(Regex.IsMatch(parser, column + @"\b[^\n]*label " + Regex.Escape(label) + @"\b"),
                    $"BruceEDR-parser.kql does not read {column} as '{label}'");
            }

        Assert.Contains($"DeviceVendor == \"{EventFormatters.VendorName}\" and DeviceProduct == \"{EventFormatters.ProductName}\"", parser);
    }

    [Fact]
    public void The_Sentinel_Content_Agrees_With_The_Formatter_On_Severity_Triggers_And_Columns()
    {
        string parser = Read("sentinel", "BruceEDR-parser.kql");
        string contained = Read("sentinel", "analytic-rule-contained.kql");
        string notContained = Read("sentinel", "analytic-rule-not-contained.kql");
        // The verdict is written before the mode is looked at, so the alert cannot say that anything was stopped.
        Assert.DoesNotContain("BruceEDR contained", contained);
        Assert.Contains("BruceEDR decided to contain {{Process}}", contained);
        Assert.Contains("monitor mode", contained);
        var header = new Regex(@"^CEF:0\|[^|]*\|[^|]*\|[^|]*\|[^|]*\|[^|]*\|(\d+)\|");

        foreach (var (line, e) in CefLines.Zip(SiemSamplesTests.Events()))
        {
            string severity = header.Match(line).Groups[1].Value;
            if (e.Level == "ERROR") { Assert.Equal("0", severity); continue; }
            Assert.Contains($"LogSeverity == \"{severity}\", \"{e.Level}\"", parser);
            if (e.Level == "QUARANTINE") Assert.Contains($"LogSeverity == \"{severity}\"", contained);
        }
        Assert.Contains($"DeviceAction == \"{ResponseManager.NotContainedTrigger}\"", notContained);

        // The rules use only columns the mapping gives BruceEDR's keys, plus the header and table columns.
        var allowed = CommonSecurityLogColumn.Values.Concat(new[]
        {
            "CommonSecurityLog", "DeviceVendor", "DeviceProduct", "LogSeverity", "TimeGenerated", "DeviceEventClassID", "Activity", "Computer",
        }).ToHashSet(StringComparer.Ordinal);
        foreach (var kql in new[] { parser, contained, notContained })
        {
            string code = string.Join("\n", kql.Split('\n').Select(l => { int c = l.IndexOf("//", StringComparison.Ordinal); return c < 0 ? l : l[..c]; }));
            code = Regex.Replace(code, "\"[^\"]*\"", "");
            foreach (Match m in Regex.Matches(code, @"\b(Device[A-Za-z0-9]+|Source[A-Za-z0-9]+|Destination[A-Za-z0-9]+|File[A-Z][A-Za-z0-9]+|FlexString[0-9A-Za-z]+|ReceiptTime|LogSeverity)\b"))
                Assert.True(allowed.Contains(m.Value), $"the Sentinel content reads the column {m.Value}, which no key BruceEDR writes is mapped to");
        }

        // The Syslog-table parser reads native properties only.
        foreach (Match m in Regex.Matches(Read("sentinel", "BruceEDR-syslog-parser.kql"), @"\be\.([A-Za-z0-9]+)"))
            Assert.True(NativeFields.Contains(m.Groups[1].Value), $"BruceEDR-syslog-parser.kql reads e.{m.Groups[1].Value}, which the native event does not have");
        Assert.Contains($"ProcessName == \"{new SyslogConfig().AppName}\"", Read("sentinel", "BruceEDR-syslog-parser.kql"));
    }

    // ===================================================================== Wazuh

    private static XElement WazuhFile(string name) => XElement.Parse("<root>" + Read("wazuh", name) + "</root>");

    [Fact]
    public void The_Wazuh_Rules_Are_Well_Formed_And_Only_Name_Fields_And_Values_The_Agent_Emits()
    {
        var root = WazuhFile("bruceedr_rules.xml");
        var rules = root.Descendants("rule").ToList();
        Assert.True(rules.Count >= 10);

        var ids = rules.Select(r => int.Parse(r.Attribute("id")!.Value)).ToList();
        Assert.Equal(ids.Count, ids.Distinct().Count());
        Assert.All(ids, id => Assert.InRange(id, 100000, 120000));   // the range Wazuh keeps for custom rules
        Assert.All(rules, r => Assert.InRange(int.Parse(r.Attribute("level")!.Value), 0, 16));
        Assert.All(rules, r => Assert.False(string.IsNullOrWhiteSpace(r.Element("description")?.Value)));

        foreach (var r in rules)
        {
            foreach (var f in r.Elements("field"))
                Assert.True(NativeFields.Contains(f.Attribute("name")!.Value), $"rule {r.Attribute("id")!.Value}: field '{f.Attribute("name")!.Value}' is not in the native event");
            foreach (Match m in Regex.Matches(r.Element("description")!.Value, @"\$\(([^)]+)\)"))
                Assert.True(NativeFields.Contains(m.Groups[1].Value), $"rule {r.Attribute("id")!.Value}: $({m.Groups[1].Value}) is not in the native event");
            foreach (var parent in (r.Element("if_sid")?.Value ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                Assert.Contains(int.Parse(parent), ids);
        }

        // Every literal a rule compares a field with is a value the code really writes.
        var levels = new[] { "INFO", "ACTION", "WARN", "ERROR", "QUARANTINE" };
        var categories = new[] { "detection", "response", "system", "api" };
        var triggers = new[]
        {
            OutputTest.Trigger, ResponseManager.ContainedTrigger, ResponseManager.NotContainedTrigger,
            BruceEDR.Core.BruceHost.AnalystActionFailedTrigger, BruceEDR.Core.BruceHost.AnalystActionIncompleteTrigger,
            BruceEDR.Core.BruceHost.ScoutActionFailedTrigger,
        };
        foreach (var f in rules.SelectMany(r => r.Elements("field")))
        {
            var literals = f.Value.Split('|').Where(v => v.StartsWith('^') && v.EndsWith('$')).Select(v => v[1..^1]).ToList();
            string[]? valid = f.Attribute("name")!.Value switch { "Level" => levels, "Category" => categories, "Trigger" => triggers, _ => null };
            if (valid is null) continue;
            Assert.NotEmpty(literals);
            foreach (var literal in literals) Assert.Contains(literal, valid);
        }

        // And the samples fall where the rules mean them to: each event's level has a rule of its own.
        foreach (var level in levels)
            Assert.Contains(rules, r => r.Elements("field").Any(f => f.Attribute("name")!.Value == "Level" && f.Value == "^" + level + "$"));
    }

    [Fact]
    public void The_Wazuh_Decoder_Is_Well_Formed_And_Its_Prematch_Fits_The_Syslog_Header_The_Sink_Writes()
    {
        var decoders = WazuhFile("bruceedr_decoders.xml").Elements("decoder").ToList();
        Assert.Equal(2, decoders.Count);
        Assert.All(decoders, d => Assert.Equal("JSON_Decoder", d.Element("plugin_decoder")!.Value));
        Assert.All(decoders, d => Assert.Equal("after_prematch", d.Element("plugin_decoder")!.Attribute("offset")!.Value));

        // Wazuh's own expression syntax is close enough to .NET's for these two patterns (\d, \w, \S, +, ^, |)
        // that they can be tried on the generated lines: after the prematch, what is left must be the JSON.
        var first = new Regex(decoders[0].Element("prematch")!.Value);
        foreach (var line in SiemSamplesTests.SampleLines("syslog-native.log"))
        {
            var m = first.Match(line);
            Assert.True(m.Success, "the prematch does not match: " + line[..60]);
            using var doc = JsonDocument.Parse(line[(m.Index + m.Length)..]);
            Assert.True(doc.RootElement.TryGetProperty("Level", out _));
        }
        var second = new Regex(decoders[1].Element("prematch")!.Value);
        Assert.Equal("^BruceEDR$", decoders[1].Element("program_name")!.Value);
        Assert.StartsWith("{", second.Replace("detection - {\"Level\":\"WARN\"}", "", 1));
        Assert.StartsWith("{", second.Replace("- {\"Level\":\"WARN\"}", "", 1));
    }

    // ===================================================================== the folder as a whole

    [Fact]
    public void The_Native_Sample_Always_Carries_The_Fields_The_Syslog_Note_Says_Are_Always_There()
    {
        string note = Read("generic-syslog.md");
        foreach (var line in SiemSamplesTests.SampleLines("native.jsonl"))
        {
            using var doc = JsonDocument.Parse(line);
            // ProcessStartUtc, TrustDiscount and Source are left out of the JSON when there is nothing to say; the note names all three.
            var optional = new[] { nameof(BruceEvent.ProcessStartUtc), nameof(BruceEvent.TrustDiscount), nameof(BruceEvent.Source) };
            foreach (var field in NativeFields.Where(f => !optional.Contains(f)))
            {
                Assert.True(doc.RootElement.TryGetProperty(field, out _), field + " is missing from a native event");
                Assert.Contains("`" + field + "`", note);
            }
            foreach (var field in optional) Assert.Contains("`" + field + "`", note);
        }
        // The severities in the note are the ones the sink computes.
        foreach (var (line, e) in SiemSamplesTests.SampleLines("syslog-native.log").Zip(SiemSamplesTests.Events()))
        {
            string pri = line[..line.IndexOf('>')] + ">";
            Assert.Matches(@"\| `" + e.Level + @"` \| [^|]+ \| `" + Regex.Escape(pri) + @"` \|", note);
        }
    }

    [Fact]
    public void Every_Siem_File_Says_It_Was_Not_Run_Against_The_Product_And_Carries_No_Local_Detail()
    {
        string root = TeachingFixtures.RepoFile("integrations", "siem");
        var files = Directory.GetFiles(root, "*", SearchOption.AllDirectories)
            // Judged on the path inside the folder: a checkout that itself sits in a folder named "samples" must not hide every file.
            .Where(f => !(Path.DirectorySeparatorChar + Path.GetRelativePath(root, f)).Contains(Path.DirectorySeparatorChar + "samples" + Path.DirectorySeparatorChar)).ToList();
        Assert.True(files.Count >= 14);
        foreach (var file in files)
        {
            string text = File.ReadAllText(file);
            string name = Path.GetRelativePath(root, file);
            Assert.False(text.Contains((char)0x2014) || text.Contains((char)0x2013), name + ": a dash that the release script rejects");
            foreach (var needle in new[] { "cfagent", "vmwar", Environment.MachineName, Environment.UserName })
                Assert.False(text.Contains(needle, StringComparison.OrdinalIgnoreCase), $"{name}: '{needle}'");
            if (name.EndsWith(".json", StringComparison.Ordinal))
            {
                using var _ = JsonDocument.Parse(text);
                continue;   // JSON has no comments; the folder README and docs/SIEM.md carry the statement for these
            }
            Assert.True(Regex.IsMatch(text, @"not\s+run\s+against\s+(a|the)\s+live|NOT run against a live|None of it was run against the product", RegexOptions.IgnoreCase),
                name + " does not say that it was written from the documentation and not run against a live instance");
        }
    }

    [Fact]
    public void The_Release_Ships_The_Siem_Folder()
    {
        string script = File.ReadAllText(TeachingFixtures.RepoFile("publish-release.ps1"));
        Assert.Contains("integrations/siem", script);
        // The installer harvests the whole staged folder, so what the script stages is what the MSI installs.
        Assert.Contains(@"!(bindpath.stage)\**", File.ReadAllText(TeachingFixtures.RepoFile("installer", "Package.wxs")));
    }
}
