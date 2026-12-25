using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace BruceEDR.Configuration;

/// <summary>
/// Changes a config file in place: only the values that differ are written, and everything else stays as the person typed it, with its
/// comments, the settings BruceEDR does not know, the order of the keys, the indentation and the line endings. A save used to write the
/// whole file from the settings in memory, which dropped all of that without a word.
/// Nothing here decides what is safe to write: the result is read again by the loader and has to give exactly the settings that were to
/// be saved, otherwise it is thrown away and the caller writes the whole file.
/// </summary>
internal sealed class ConfigPatch
{
    /// <summary>
    /// A larger file is written whole. The work grows evenly with the size of the file (lists are matched through a dictionary), so this
    /// also bounds the time; a list of thousands of entries stays far below it.
    /// </summary>
    internal const int MaxBytes = 16 * 1024 * 1024;

    /// <summary>A config as its text gives it, before (<paramref name="Raw"/>) and after the checks, and the values that could not be used.</summary>
    internal sealed record Reading(JsonNode Raw, JsonNode Settled, IReadOnlyList<ConfigIssue> Errors);

    /// <summary>
    /// The new content of the file, or null when it cannot be changed in place. A file that already says what is to be saved comes
    /// back byte for byte.
    /// </summary>
    /// <param name="wanted">The settings to save, as the loader would read them from a file written whole.</param>
    /// <param name="read">The loader: reads a text as the engine does, or throws.</param>
    public static byte[]? Apply(byte[] file, Reading wanted, Func<string, Reading> read)
    {
        if (file.Length > MaxBytes) return null;
        try
        {
            string text = Decode(file);
            var now = read(text);
            // First only what differs. A value the loader had to replace does not differ from its replacement, so when the file would
            // still be refused for one, the values it names are written too, and at last every value that was replaced.
            for (int force = 0; force <= 2; force++)
            {
                var patch = new ConfigPatch(text, force, now.Errors);
                string next = patch.Changed("", now.Raw, now.Settled, wanted.Settled)
                    ? patch.Value(patch.Tree(), "", now.Raw, now.Settled, wanted.Settled) : "";
                next = next.Length == 0 ? text : patch.Slice(0, patch._root!.Start) + next + patch.Slice(patch._root.End, patch._bytes.Length);
                byte[] content = ReferenceEquals(next, text) ? file : Encode(next, file);
                if (Gives(ReferenceEquals(next, text) ? now : read(Decode(content)), wanted)) return content;
            }
            return null;
        }
        // Not JSON, a setting written twice, text in no known encoding: whatever it is, the file is not changed in place.
        catch (Exception ex) when (ex is not OutOfMemoryException) { return null; }
    }

    /// <summary>Exactly the wanted settings, and nothing the engine would refuse the file for that a file written whole would not have.</summary>
    private static bool Gives(Reading got, Reading wanted)
        => JsonNode.DeepEquals(got.Settled, wanted.Settled)
           && got.Errors.All(e => wanted.Errors.Any(w => w.Message == e.Message));

    // ------------------------------------------------------------ the text and its encoding

    /// <summary>The text as <see cref="File.ReadAllText(string)"/>, and so the loader, sees it.</summary>
    internal static string Decode(byte[] file)
    {
        using var reader = new StreamReader(new MemoryStream(file));
        return reader.ReadToEnd();
    }

    /// <summary>The text in the encoding of the file it came from, with the same byte order mark or none.</summary>
    private static byte[] Encode(string text, byte[] like)
    {
        Encoding encoding = like.AsSpan().StartsWith(Encoding.UTF8.Preamble) ? Encoding.UTF8
            : like.AsSpan().StartsWith(Encoding.Unicode.Preamble) ? Encoding.Unicode
            : like.AsSpan().StartsWith(Encoding.BigEndianUnicode.Preamble) ? Encoding.BigEndianUnicode
            : new UTF8Encoding(false);
        byte[] Bytes(string s) => encoding.GetPreamble().Concat(encoding.GetBytes(s)).ToArray();
        // Bytes that are no text in this encoding were read as a replacement character: writing that back would change what was typed.
        if (!Bytes(Decode(like)).AsSpan().SequenceEqual(like)) throw new FormatException("the file's encoding is not known");
        return Bytes(text);
    }

    // ------------------------------------------------------------ the file as a tree of positions

    /// <summary>One value in the file: where it stands, and what is in it. <c>At</c> is where a child begins, its name included.</summary>
    private sealed class Node
    {
        public JsonValueKind Kind;
        public int Start, End;
        public readonly List<(string Name, int At, Node Value)> Children = new();
    }

    private readonly byte[] _bytes;
    private readonly int _force;
    private readonly HashSet<string> _refused;
    private readonly string _newLine;
    private readonly List<int> _lines = new() { 0 };
    private string _unit = "  ";
    private bool _camel = true;
    private Node? _root;

    private ConfigPatch(string text, int force, IReadOnlyList<ConfigIssue> errors)
    {
        _bytes = Encoding.UTF8.GetBytes(text);
        _force = force;
        _refused = errors.Select(e => e.Setting).Where(s => s.Length > 0 && s != BruceConfig.ScoutRulesSetting)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < _bytes.Length; i++) if (_bytes[i] == '\n') _lines.Add(i + 1);
        int at = text.IndexOf('\n');
        _newLine = at < 0 ? Environment.NewLine : at > 0 && text[at - 1] == '\r' ? "\r\n" : "\n";
    }

    private string Slice(int from, int to) => Encoding.UTF8.GetString(_bytes, from, to - from);

    private Node Tree()
    {
        var reader = new Utf8JsonReader(_bytes, new JsonReaderOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
        reader.Read();
        _root = Read(ref reader);
        while (reader.Read()) { /* whatever follows the settings must be a comment, or this throws */ }
        if (_root.Children.Count > 0)
        {
            _camel = !char.IsUpper(_root.Children[0].Name.FirstOrDefault());
            string indent = LineIndent(_root.Children[0].At), outer = LineIndent(_root.Start);
            if (indent.Length > outer.Length) _unit = indent[outer.Length..];
        }
        return _root;
    }

    private static Node Read(ref Utf8JsonReader reader)
    {
        var node = new Node
        {
            Start = (int)reader.TokenStartIndex,
            Kind = reader.TokenType switch
            {
                JsonTokenType.StartObject => JsonValueKind.Object,
                JsonTokenType.StartArray => JsonValueKind.Array,
                JsonTokenType.Null => JsonValueKind.Null,
                _ => JsonValueKind.Undefined,      // a word, a number or a switch: only its place matters
            },
        };
        while (node.Kind is JsonValueKind.Object or JsonValueKind.Array && reader.Read()
               && reader.TokenType is not (JsonTokenType.EndObject or JsonTokenType.EndArray))
        {
            string name = "";
            int at = (int)reader.TokenStartIndex;
            if (node.Kind == JsonValueKind.Object) { name = reader.GetString()!; reader.Read(); }
            node.Children.Add((name, at, Read(ref reader)));
        }
        node.End = (int)reader.BytesConsumed;
        return node;
    }

    // ------------------------------------------------------------ what differs

    private static JsonNode? In(JsonNode? section, string name) => (section as JsonObject)?[name];
    private static string Under(string path, string name) => path.Length == 0 ? name : path + "." + name;

    private bool Changed(string path, JsonNode? raw, JsonNode? settled, JsonNode? wanted)
    {
        if (!JsonNode.DeepEquals(settled, wanted)) return true;
        if (_force == 0) return false;
        if (wanted is JsonObject section)
            return section.Any(p => Changed(Under(path, p.Key), In(raw, p.Key), In(settled, p.Key), p.Value));
        return !JsonNode.DeepEquals(raw, wanted) && !SameWord(raw, wanted) && (_force == 2 || _refused.Contains(path));
    }

    /// <summary>"Enforce " for enforce: the loader reads both the same, so what was typed stays.</summary>
    private static bool SameWord(JsonNode? a, JsonNode? b)
        => a is JsonValue x && b is JsonValue y && x.TryGetValue(out string? one) && y.TryGetValue(out string? other)
           && string.Equals(one.Trim(), other.Trim(), StringComparison.OrdinalIgnoreCase);

    // ------------------------------------------------------------ writing

    /// <summary>The new text of one value, with everything in it that did not change copied from the file.</summary>
    private string Value(Node node, string path, JsonNode? raw, JsonNode? settled, JsonNode? wanted)
    {
        if (node.Kind == JsonValueKind.Object && wanted is JsonObject section) return Section(node, path, raw, settled, section);
        if (node.Kind == JsonValueKind.Array && wanted is JsonArray list) return List(node, path, raw as JsonArray, settled as JsonArray, list);
        // A section left null is the defaults, so what is written for it is what differs from them.
        string indent = LineIndent(node.Start);
        return Render(Only(path, raw, settled, wanted), indent, indent.Length > 0, _camel);
    }

    private string Section(Node node, string path, JsonNode? raw, JsonNode? settled, JsonObject wanted)
    {
        var parts = Parts.Of(this, node);
        var inFile = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < node.Children.Count; i++)
            if (!inFile.TryAdd(node.Children[i].Name, i) && wanted.Any(p => p.Key.Equals(node.Children[i].Name, StringComparison.OrdinalIgnoreCase)))
                throw new FormatException("a setting is written twice");      // which of the two the person means is not ours to say

        bool camel = node.Children.Count > 0 ? !char.IsUpper(node.Children[0].Name.FirstOrDefault()) : _camel;
        foreach (var (name, value) in wanted)
        {
            string where = Under(path, name);
            JsonNode? before = In(raw, name), used = In(settled, name);
            if (!Changed(where, before, used, value)) continue;
            if (inFile.TryGetValue(name, out int at))
                parts.Items[at].Value = Value(node.Children[at].Value, where, before, used, value);
            else
                parts.Items.Add(parts.New(Name(name, camel) + ": ", Render(Only(where, before, used, value), parts.Indent, parts.Lines, camel)));
        }
        return parts.Text();
    }

    /// <summary>
    /// A list keeps the text, and so the comments, of every entry that is still in it: the same entry, or for an entry with something
    /// that names it (<see cref="Identity"/>) the same one with its changes put in. An entry that is new to the list gets no comment of
    /// one that left it: a note such as "seen in the March incident" beside another program would be wrong.
    /// </summary>
    private string List(Node node, string path, JsonArray? raw, JsonArray? settled, JsonArray wanted)
    {
        int count = node.Children.Count;
        if (raw is null || raw.Count != count) throw new FormatException("the list is not read entry by entry");
        if (settled?.Count != count) settled = null;            // the loader left entries out, so the places do not match

        var same = new Dictionary<string, Queue<int>>(StringComparer.Ordinal);
        void Note(string key, int i)
        {
            if (!same.TryGetValue(key, out var places)) same[key] = places = new Queue<int>();
            places.Enqueue(i);
        }
        for (int i = 0; i < count; i++)
        {
            string typed = Key(raw[i]);
            Note(typed, i);
            if (_force == 0 && settled is not null && Key(settled[i]) is var used && used != typed) Note(used, i);
        }

        var taken = new bool[count];
        int Take(string key)
        {
            if (!same.TryGetValue(key, out var places)) return -1;
            while (places.TryDequeue(out int i)) if (!taken[i]) { taken[i] = true; return i; }
            return -1;
        }
        var from = wanted.Select(w => Take(Key(w))).ToArray();
        var changed = Changes(settled ?? raw, taken, wanted, from);
        var parts = Parts.Of(this, node);
        parts.SplitHeading();
        var next = new List<Part>(wanted.Count);
        // Entries on one line each stay that way.
        bool lines = parts.Lines && !(count > 0 && node.Children[0].Value.Kind == JsonValueKind.Object
                                      && Slice(node.Children[0].Value.Start, node.Children[0].Value.End).IndexOf('\n') < 0);
        for (int w = 0; w < wanted.Count; w++)
        {
            int i = from[w];
            if (i < 0 && changed.TryGetValue(w, out int of))
            {
                i = of;
                parts.Items[i].Value = Value(node.Children[i].Value, path + "[]", raw[i], settled is null ? raw[i] : settled[i], wanted[w]);
            }
            next.Add(i >= 0 ? parts.Items[i] : parts.New("", Render(wanted[w], parts.Indent, lines, _camel)));
        }
        parts.Items = next;
        return parts.Text();
    }

    /// <summary>
    /// Which entry of the file each wanted one is a change of, for those that are not in the file as they are. Several entries can have
    /// one identity (two rules for one name). Then the two that have the most in common belong together, and only when neither has as
    /// much in common with another: a guess could put the comment of an entry that is gone beside the one that stayed.
    /// </summary>
    private static Dictionary<int, int> Changes(JsonArray file, bool[] taken, JsonArray wanted, int[] from)
    {
        var groups = new Dictionary<string, (List<int> File, List<int> Wanted)>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < file.Count; i++)
        {
            if (taken[i] || Identity(file[i]) is not { } key) continue;
            if (!groups.TryGetValue(key, out var group)) groups[key] = group = (new(), new());
            group.File.Add(i);
        }
        for (int w = 0; w < wanted.Count; w++)
            if (from[w] < 0 && Identity(wanted[w]) is { } key && groups.TryGetValue(key, out var group)) group.Wanted.Add(w);

        var pairs = new Dictionary<int, int>();
        foreach (var (inFile, now) in groups.Values)
        {
            if (now.Count == 0 || (long)inFile.Count * now.Count > 256) continue;      // so many alike cannot be told apart, nor in time
            int Alike(int i, int w) => ((JsonObject)wanted[w]!).Count(p => JsonNode.DeepEquals(p.Value, In(file[i], p.Key)));
            foreach (int w in now)
            {
                int best = inFile.MaxBy(i => Alike(i, w)), much = Alike(best, w);
                if (inFile.All(i => i == best || Alike(i, w) < much) && now.All(o => o == w || Alike(best, o) < much)) pairs[w] = best;
            }
        }
        return pairs;
    }

    private static string Key(JsonNode? entry) => entry?.ToJsonString() ?? "null";

    /// <summary>What makes an entry the same one after a change: its id, what it matches, the program it names. Null when nothing does.</summary>
    private static string? Identity(JsonNode? entry)
    {
        if (entry is not JsonObject o) return null;
        string Of(params string[] names) => string.Join("\n", names.Select(n => (o[n]?.ToString() ?? "").Trim()));
        string key = o.ContainsKey("Id") ? Of("Id")
            : o.ContainsKey("Match") ? Of("Match", "Value")
            : o.ContainsKey("Rule") ? Of("Rule", "Path", "Signer", "Sha256", "Parent", "ParentSigner", "CommandLineContains", "Folder")
            : o.ContainsKey("Image") ? Of("Image")
            : o.ContainsKey("Name") ? Of("Name") : "";
        return key.Trim().Length == 0 ? null : key;
    }

    /// <summary>Of a section the file does not have, only the settings that differ from what it has without it.</summary>
    private JsonNode? Only(string path, JsonNode? raw, JsonNode? settled, JsonNode? wanted)
    {
        if (wanted is not JsonObject section) return wanted;
        var only = new JsonObject();
        foreach (var (name, value) in section)
            if (Changed(Under(path, name), In(raw, name), In(settled, name), value))
                only[name] = Only(Under(path, name), In(raw, name), In(settled, name), value)?.DeepClone();
        return only;
    }

    private static string Name(string name, bool camel) => JsonSerializer.Serialize(camel ? JsonNamingPolicy.CamelCase.ConvertName(name) : name);

    private string Render(JsonNode? node, string indent, bool lines, bool camel)
    {
        string inner = indent + _unit;
        var items = node switch
        {
            JsonObject o => o.Select(p => Name(p.Key, camel) + ": " + Render(p.Value, inner, lines, camel)).ToList(),
            JsonArray a => a.Select(v => Render(v, inner, lines, camel)).ToList(),
            _ => null,
        };
        if (items is null) return Key(node);
        var (open, close) = node is JsonObject ? ("{", "}") : ("[", "]");
        return items.Count == 0 ? open + close
            : lines ? open + _newLine + inner + string.Join("," + _newLine + inner, items) + _newLine + indent + close
            : open + " " + string.Join(", ", items) + " " + close;
    }

    /// <summary>The white space the line of <paramref name="at"/> starts with. Looked up, and cut short, so a file on one line costs no more than another.</summary>
    private string LineIndent(int at)
    {
        int line = _lines.BinarySearch(at);
        int start = _lines[line >= 0 ? line : ~line - 1], end = start;
        while (end < at && end - start < 256 && _bytes[end] is (byte)' ' or (byte)'\t') end++;
        return Slice(start, end);
    }

    // ------------------------------------------------------------ a section or list, cut into its entries

    /// <summary>
    /// One entry with what belongs to it: the lines before it (<see cref="Lead"/>), its name, its value, what stands before its comma,
    /// and the comment after it on the same line.
    /// </summary>
    private sealed class Part
    {
        /// <summary>Null for a new entry: it is spaced like the ones around it.</summary>
        public string? Lead;
        public string Name = "", Value = "", BeforeComma = "", Trail = "";
        /// <summary>Whether it was the first one in the file. On one line, an entry that no longer is, or now is, is spaced anew.</summary>
        public bool First;
    }

    private sealed class Parts
    {
        public List<Part> Items = new();
        /// <summary>Whether entries stand on lines of their own, and how far in.</summary>
        public bool Lines;
        public string Indent = "";

        private ConfigPatch _in = null!;
        private string _open = "", _close = "", _header = "", _footer = "", _outer = "", _first = "", _next = " ";
        private bool _wasEmpty, _commaAtEnd;

        public static Parts Of(ConfigPatch patch, Node node)
        {
            var p = new Parts { _in = patch, _open = patch.Slice(node.Start, node.Start + 1), _close = patch.Slice(node.End - 1, node.End) };
            var children = node.Children;
            int close = node.End - 1;
            string gap = patch.Slice(node.Start + 1, children.Count > 0 ? children[0].At : close);
            int cut = SameLine(gap, last: false);
            p._header = gap[..cut];
            string rest = gap[cut..];
            for (int i = 0; i < children.Count; i++)
            {
                bool last = i == children.Count - 1;
                var (_, at, value) = children[i];
                gap = patch.Slice(value.End, last ? close : children[i + 1].At);
                int comma = Comma(gap);
                string after = gap[(comma + 1)..];
                cut = SameLine(after, last);
                p.Items.Add(new Part
                {
                    Lead = rest, First = i == 0, Name = patch.Slice(at, value.Start), Value = patch.Slice(value.Start, value.End),
                    BeforeComma = comma < 0 ? "" : gap[..comma], Trail = after[..cut],
                });
                rest = after[cut..];
                if (last) p._commaAtEnd = comma >= 0;
            }
            p._footer = rest;
            p._wasEmpty = children.Count == 0;
            p._outer = patch.LineIndent(node.Start);
            string? broken = p.Items.Select(i => i.Lead).FirstOrDefault(l => l!.Contains('\n'));
            p.Lines = broken is not null || (p._wasEmpty && (patch._bytes.AsSpan().IndexOf((byte)'\n') >= 0 || node == patch._root));
            p.Indent = broken is not null ? broken[(broken.LastIndexOf('\n') + 1)..] : p._outer + patch._unit;
            if (p.Indent.Trim().Length > 0) p.Indent = p._outer + patch._unit;       // a comment stands before the entry on its line
            if (p.Items.Count > 0 && string.IsNullOrWhiteSpace(p.Items[0].Lead)) p._first = p.Items[0].Lead!;
            if (p.Items.Count > 1 && string.IsNullOrWhiteSpace(p.Items[1].Lead)) p._next = p.Items[1].Lead!;
            return p;
        }

        public Part New(string name, string value) => new() { Name = name, Value = value };

        /// <summary>
        /// A comment above the first entry that a blank line sets apart is about the list: it stays on top when that entry leaves the
        /// list or another one is put before it.
        /// </summary>
        public void SplitHeading()
        {
            if (Items.Count == 0) return;
            string lead = Items[0].Lead!;
            int cut = -1;
            bool blank = false, comment = false;             // nothing on this line so far; a comment before it
            for (int i = 0; i < lead.Length; i++)
            {
                if (lead[i] == '\n')
                {
                    if (blank && comment) cut = i > 0 && lead[i - 1] == '\r' ? i - 1 : i;
                    blank = true;
                }
                else if (lead[i] == '/') { comment = true; blank = false; i = CommentEnd(lead, i) - 1; }
            }
            if (cut < 0) return;
            _header += lead[..cut];
            Items[0].Lead = lead[cut..];
        }

        public string Text()
        {
            var text = new StringBuilder(_open);
            bool open = false;                                       // the text so far ends inside a comment that runs to the end of its line
            void Add(string piece)
            {
                if (piece.Length == 0) return;
                if (open && piece[0] is not ('\r' or '\n')) text.Append(_in._newLine).Append(Indent);
                text.Append(piece);
                open = false;
            }
            void AddTrivia(string piece) { Add(piece); if (piece.Length > 0) open = OpenEnd(piece); }

            AddTrivia(_header);
            for (int i = 0; i < Items.Count; i++)
            {
                var item = Items[i];
                bool anew = item.Lead is null || (!Lines && item.First != (i == 0) && string.IsNullOrWhiteSpace(item.Lead));
                AddTrivia(!anew ? item.Lead! : Lines ? _in._newLine + Indent : i == 0 ? _first : _next);
                Add(item.Name);
                Add(item.Value);
                AddTrivia(item.BeforeComma);
                if (i < Items.Count - 1 || _commaAtEnd) Add(",");
                AddTrivia(item.Trail);
            }
            string footer = Items.Count == 0 && _header.Length == 0 && string.IsNullOrWhiteSpace(_footer) && !_wasEmpty ? "" : _footer;
            if (_wasEmpty && Items.Count > 0 && Lines && !footer.Contains('\n')) footer = footer.TrimEnd() + _in._newLine + _outer;
            AddTrivia(footer);
            Add(_close);
            return text.ToString();
        }

        // What stands between two entries is white space, one comma and comments; the reader has checked that already.

        /// <summary>Where the comment that starts at <paramref name="i"/> ends; a comment to the end of the line ends before the line break.</summary>
        private static int CommentEnd(string s, int i)
        {
            if (s[i + 1] == '*') return s.IndexOf("*/", i + 2, StringComparison.Ordinal) + 2;
            int end = s.AsSpan(i).IndexOfAny('\r', '\n');
            return end < 0 ? s.Length : i + end;
        }

        private static int Comma(string s)
        {
            for (int i = 0; i < s.Length; i++)
            {
                if (s[i] == ',') return i;
                if (s[i] == '/') i = CommentEnd(s, i) - 1;
            }
            return -1;
        }

        /// <summary>
        /// How much of <paramref name="s"/> belongs to the line it starts on. When another entry follows on that line, nothing does: a
        /// comment between the two is about the second. After the last entry a comment is about that entry.
        /// </summary>
        private static int SameLine(string s, bool last)
        {
            int comment = 0;
            for (int i = 0; i < s.Length; i++)
            {
                if (s[i] is '\r' or '\n') return i;
                if (s[i] != '/') continue;
                comment = CommentEnd(s, i);
                i = comment - 1;
            }
            return last ? comment : 0;
        }

        private static bool OpenEnd(string s)
        {
            for (int i = 0; i < s.Length; i++)
            {
                if (s[i] != '/') continue;
                bool line = s[i + 1] == '/';
                i = CommentEnd(s, i) - 1;
                if (line && i == s.Length - 1) return true;
            }
            return false;
        }
    }
}
