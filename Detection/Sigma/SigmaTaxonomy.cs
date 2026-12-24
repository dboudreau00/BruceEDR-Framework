using BruceEDR.Core;

namespace BruceEDR.Detection.Sigma;

/// <summary>How a Sigma field is turned into rule conditions.</summary>
internal enum FieldHandling
{
    /// <summary>The value is matched against one rule field as Sigma says.</summary>
    Plain,
    /// <summary>The acting process's image path. A value that names only the file (<c>endswith '\x.exe'</c>) is matched against its file name.</summary>
    Image,
    /// <summary>The parent's image. BruceEDR knows the parent by its file name only, so only file-name forms translate.</summary>
    ParentImage,
    /// <summary>An exact access mask (<c>0x1010</c>), compared as a number.</summary>
    GrantedAccess,
    /// <summary>The registry operation (SetValue, CreateKey, DeleteKey, DeleteValue).</summary>
    RegistryEventType,
    /// <summary>Who opened the connection. BruceEDR's network signal is a connection this machine opened.</summary>
    Initiated
}

internal sealed record FieldSpec(string Sigma, string BruceField, FieldHandling Handling, string Note);

internal sealed record CategorySpec(string Name, SignalKind Kind, FieldSpec[] Fields, string Note);

/// <summary>
/// The Sigma log sources BruceEDR has a signal for, and the fields of each it can match. Names follow the SigmaHQ
/// field taxonomy for Windows (the Sysmon field names). A field that is not here leaves the rule out, with a reason:
/// matching it against something else would make the rule fire on events the Sigma rule does not describe.
/// </summary>
public static class SigmaTaxonomy
{
    private static readonly FieldSpec ImageField =
        new("Image", "imagePath", FieldHandling.Image, "the process that did it; a value that only names the file is matched against processName");
    private static readonly FieldSpec UserField =
        new("User", "user", FieldHandling.Plain, "only signals that carry a user (replays; the live monitors do not attribute one yet)");

    internal static readonly CategorySpec[] Specs =
    {
        new("process_creation", SignalKind.ProcessStart, new[]
        {
            new FieldSpec("Image", "imagePath", FieldHandling.Image, "the new process; a value that only names the file is matched against processName"),
            new FieldSpec("CommandLine", "commandLine", FieldHandling.Plain, ""),
            new FieldSpec("ParentImage", "parentName", FieldHandling.ParentImage, "file-name forms only (endswith '\\x.exe'): BruceEDR knows the parent by its file name"),
            UserField
        }, "a process started; the list of processes already running when monitoring began is not a start and never matches"),
        new("file_event", SignalKind.FileCreate, new[]
        {
            new FieldSpec("TargetFilename", "filePath", FieldHandling.Plain, ""),
            ImageField, UserField
        }, "a file was created or overwritten; a plain open of an existing file or folder never matches"),
        new("file_delete", SignalKind.FileDelete, new[]
        {
            new FieldSpec("TargetFilename", "filePath", FieldHandling.Plain, ""),
            ImageField, UserField
        }, "a file was deleted, or opened to be deleted when it is closed"),
        new("network_connection", SignalKind.NetworkConnect, new[]
        {
            new FieldSpec("DestinationIp", "remoteAddress", FieldHandling.Plain, ""),
            new FieldSpec("DestinationPort", "remotePort", FieldHandling.Plain, ""),
            new FieldSpec("Initiated", "(always 'true')", FieldHandling.Initiated, "every network signal is a connection this machine opened: 'true' always holds, 'false' never does"),
            ImageField, UserField
        }, "an outbound connection this machine opened"),
        new("dns_query", SignalKind.DnsQuery, new[]
        {
            new FieldSpec("QueryName", "domain", FieldHandling.Plain, ""),
            ImageField, UserField
        }, "a process looked up a name"),
        new("image_load", SignalKind.ImageLoad, new[]
        {
            new FieldSpec("ImageLoaded", "filePath", FieldHandling.Plain, ""),
            ImageField, UserField
        }, "a process loaded a DLL or other image"),
        new("process_access", SignalKind.ProcessAccess, new[]
        {
            new FieldSpec("SourceImage", "imagePath", FieldHandling.Image, "the process that opened the handle; a value that only names the file is matched against processName"),
            new FieldSpec("GrantedAccess", "desiredAccess", FieldHandling.GrantedAccess, "exact masks only (0x1010); no contains or endswith"),
            UserField
        }, "one process opened a handle to another; the live monitor reports only the sensitive rights (memory read or write, thread creation, terminate)"),
        RegistryCategory("registry_event", "any registry change BruceEDR sees: a value set, a key created, a key or value deleted or renamed"),
        RegistryCategory("registry_set", "a registry value was set"),
        RegistryCategory("registry_add", "a registry key was created"),
        RegistryCategory("registry_delete", "a registry key or value was deleted"),
    };

    private static CategorySpec RegistryCategory(string name, string note) => new(name, SignalKind.RegistryWrite, new[]
    {
        new FieldSpec("TargetObject", "registryTarget", FieldHandling.Plain, "the full key and value name, HKLM\\... or HKU\\..., as Sysmon writes it: every control set is CurrentControlSet and an unnamed value is (Default)"),
        new FieldSpec("EventType", "detail", FieldHandling.RegistryEventType, "SetValue, CreateKey, DeleteKey, DeleteValue, RenameKey or RenameValue (renames come from replayed Sysmon recordings; the live monitor does not report them)"),
        ImageField, UserField
    }, note);

    /// <summary>Every category BruceEDR translates, with its signal kind and fields. For the docs and the Lab page.</summary>
    public static IReadOnlyList<SigmaCategory> Categories { get; } = Specs
        .Select(s => new SigmaCategory(s.Name, s.Kind,
            s.Fields.Select(f => new SigmaFieldMapping(f.Sigma, f.BruceField, f.Note)).ToArray(), s.Note))
        .ToArray();

    /// <summary>
    /// Sigma fields of these log sources that BruceEDR has nothing to compare with, and why. Any other field not in
    /// <see cref="Categories"/> gets a general reason.
    /// </summary>
    public static IReadOnlyDictionary<string, string> NotTranslated { get; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["OriginalFileName"] = "BruceEDR does not read the version resource of an image, so there is no original file name to compare",
        ["Hashes"] = "BruceEDR's signals do not carry file hashes",
        ["Imphash"] = "BruceEDR's signals do not carry import hashes",
        ["ParentCommandLine"] = "BruceEDR's rules see the parent by its file name only, not its command line",
        ["ParentUser"] = "BruceEDR's rules do not see the parent's user",
        ["CurrentDirectory"] = "BruceEDR's process signal does not carry the working folder",
        ["IntegrityLevel"] = "BruceEDR's process signal does not carry the integrity level",
        ["LogonId"] = "BruceEDR's signals do not carry the logon session",
        ["LogonGuid"] = "BruceEDR's signals do not carry the logon session",
        ["TerminalSessionId"] = "BruceEDR's signals do not carry the terminal session",
        ["Product"] = "BruceEDR does not read the version resource of an image",
        ["Company"] = "BruceEDR does not read the version resource of an image",
        ["Description"] = "BruceEDR does not read the version resource of an image",
        ["FileVersion"] = "BruceEDR does not read the version resource of an image",
        ["TargetImage"] = "BruceEDR's process-access signal carries the target's process id, not its image path",
        ["TargetUser"] = "BruceEDR's process-access signal does not carry the target's user",
        ["SourceUser"] = "BruceEDR's process-access signal does not carry the source's user",
        ["CallTrace"] = "BruceEDR's process-access signal does not carry a call stack",
        ["Details"] = "BruceEDR's registry signal carries the key and value name, not the data written",
        ["NewName"] = "BruceEDR's registry signal does not carry the new name of a renamed key or value",
        ["DestinationHostname"] = "BruceEDR's network signal carries the address and port, not a host name (a dns_query rule can match the name)",
        ["DestinationIsIpv6"] = "BruceEDR's network signal does not carry this flag",
        ["SourceIp"] = "BruceEDR's network signal carries only the remote end",
        ["SourcePort"] = "BruceEDR's network signal carries only the remote end",
        ["SourceHostname"] = "BruceEDR's network signal carries only the remote end",
        ["Protocol"] = "BruceEDR's network signal is TCP connections only and does not carry the protocol",
        ["QueryResults"] = "BruceEDR's DNS signal carries the name looked up, not the answer",
        ["QueryStatus"] = "BruceEDR's DNS signal does not carry the result code as Sysmon writes it",
        ["Signed"] = "BruceEDR's image-load signal does not carry the signature",
        ["Signature"] = "BruceEDR's image-load signal does not carry the signature",
        ["SignatureStatus"] = "BruceEDR's image-load signal does not carry the signature",
        ["CreationUtcTime"] = "BruceEDR's file signal does not carry the file's creation time",
        ["IsExecutable"] = "BruceEDR's file signal does not say whether the file is an executable",
        ["EventID"] = "category rules are matched by signal kind, not by event id",
        ["Provider_Name"] = "category rules are matched by signal kind, not by provider",
        ["ProcessGuid"] = "BruceEDR identifies processes by id and start time, not by a GUID",
        ["ParentProcessGuid"] = "BruceEDR identifies processes by id and start time, not by a GUID",
        ["SourceProcessGUID"] = "BruceEDR identifies processes by id and start time, not by a GUID",
        ["TargetProcessGUID"] = "BruceEDR identifies processes by id and start time, not by a GUID",
    };

    internal static CategorySpec? Find(string? category)
        => category is null ? null : Array.Find(Specs, s => string.Equals(s.Name, category, StringComparison.OrdinalIgnoreCase));
}
