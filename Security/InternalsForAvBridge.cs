using System.Runtime.CompilerServices;

// The antivirus bridge companion (BruceEDR.AvBridge.exe) is built from the same source tree as the core and shares its config model,
// file checks, event shape and process-start rules. It is the one program besides the tests and the other companions that sees the
// core's internal members.
[assembly: InternalsVisibleTo("BruceEDR.AvBridge")]
