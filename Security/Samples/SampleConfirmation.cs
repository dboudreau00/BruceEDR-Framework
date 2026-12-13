using System.Globalization;

namespace BruceEDR.Security.Samples;

/// <summary>
/// The words a person reads before a file leaves the PC. The desktop app's dialog and <c>--submit</c> show the same text,
/// so neither can say less than the other.
/// </summary>
public static class SampleConfirmation
{
    /// <summary>What sharing means at each service. UnpacMe's terms could not be read, so its line says exactly that.</summary>
    public static string SharingText(SampleService service) => service == SampleService.VirusTotal
        ? "The whole file and its name are sent to VirusTotal. Under VirusTotal's terms an uploaded file is shared with its security " +
          "partners and can be shared with its premium customers, and the report on it is public. An upload can never be taken back."
        : "The whole file and its name would be sent to UnpacMe. UnpacMe's own terms on sharing and keeping samples could not be read " +
          "for this version, so treat an upload as public and permanent.";

    public const string NeverText =
        "Never upload documents, mail, or anything that may hold personal or company data: only a program you believe is " +
        "malicious. Check the service's current terms before using it at work.";

    /// <summary>The full confirmation: the file, its size and SHA-256, the service, and what will be shared.</summary>
    public static string Text(SampleService service, string filePath, long bytes, string sha256)
    {
        string name = SampleServices.Name(service);
        return $"Upload this file to {name}?\n\n" +
               $"File:     {Path.GetFileName(filePath)}\n" +
               $"Folder:   {Path.GetDirectoryName(filePath)}\n" +
               $"Size:     {bytes.ToString("N0", CultureInfo.InvariantCulture)} bytes\n" +
               $"SHA-256:  {sha256}\n" +
               $"Service:  {name} ({SampleServices.Host(service)})\n\n" +
               SharingText(service) + "\n\n" + NeverText;
    }
}
