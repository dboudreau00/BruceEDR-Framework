using BruceEDR.Companions;
using BruceEDR.AvBridgeExe;

// BruceEDR Antivirus Bridge: the shared runner does the command line, the service, the hub connection, the log and the status file.
return await CompanionRunner.Run(args, new AvBridgeCompanion());
