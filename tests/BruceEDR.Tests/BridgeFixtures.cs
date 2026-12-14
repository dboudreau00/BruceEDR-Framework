using BruceEDR.Core;
using BruceEDR.Security.Scan;
using BruceEDR.Security.Samples;
namespace BruceEDR.Tests;

// Encode a fixture's generation as distinct start ticks. Production uses the actual process start.
internal static class BridgeFixtures
{
    private static ScanSubject Subject(ProfileSnapshot p) => new()
    {
        Pid = p.Pid, ProcessName = p.ProcessName, ImagePath = p.ImagePath, IncidentId = p.IncidentId,
        Sha256 = p.Sha256, Score = p.Score, ParentPid = p.ParentPid, ProcessStartUtc = new DateTime(p.Generation, DateTimeKind.Utc)
    };
    public static bool OnVerdict(this SecondOpinion o, ProfileSnapshot p) => o.OnVerdict(Subject(p));
    public static bool OnVerdict(this SampleSubmission o, ProfileSnapshot p) => o.OnVerdict(Subject(p));
    public static bool OnPlaybookAction(this SecondOpinion o, ProfileSnapshot p) => o.OnPlaybookAction(Subject(p));
}
