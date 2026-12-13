using System.Runtime.CompilerServices;

// The Forwarder companion (BruceEDR.Forwarder.exe) is built from the same source tree as the core and shares its event
// shape, formatters and config helpers. It is the one program besides the tests that sees the core's internal members.
[assembly: InternalsVisibleTo("BruceEDR.Forwarder")]
