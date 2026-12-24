using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using BruceEDR.Configuration;

namespace BruceEDR.Security;

/// <summary>What can be said about a file's Authenticode signature.</summary>
public enum SignatureState
{
    /// <summary>No embedded signature, and no Windows security catalog lists the file.</summary>
    NotSigned = 0,
    /// <summary>A signature, embedded or in a catalog, verifies; the publisher it names is known.</summary>
    Signed,
    /// <summary>A signature is there but did not verify, or the file could not be read to check. Not the same as unsigned.</summary>
    Unverified,
}

/// <summary>
/// Full Authenticode verification: validates the signature chain with
/// WinVerifyTrust (optionally with revocation), then authorises the file only if
/// its signer thumbprint is pinned, or (when enabled) its signer subject is on the
/// publisher allowlist. Replaces the earlier subject-name-only check. The allowlist
/// is swappable for hot-reload.
/// </summary>
public sealed class AuthenticodeVerifier
{
    private volatile AllowlistConfig _allow;

    public AuthenticodeVerifier(AllowlistConfig allow) => _allow = allow;

    private long _allowlistVersion;

    /// <summary>
    /// Changes whenever an update changes who is trusted: the publishers, the pinned thumbprints, subject matching or
    /// revocation checking. A holder of trust verdicts (the detection engine) compares it to tell that its verdicts are
    /// stale, so a publisher trusted or no longer trusted applies to programs that are already running.
    /// </summary>
    public long AllowlistVersion => Interlocked.Read(ref _allowlistVersion);

    public void UpdateAllowlist(AllowlistConfig allow)
    {
        var before = _allow;
        _allow = allow;
        if (!SameTrust(before, allow)) Interlocked.Increment(ref _allowlistVersion);
    }

    /// <summary>True when the two lists trust exactly the same files (publisher names compare without case, as they match).</summary>
    private static bool SameTrust(AllowlistConfig a, AllowlistConfig b)
        => a.AllowSubjectMatch == b.AllowSubjectMatch && a.CheckRevocation == b.CheckRevocation &&
           new HashSet<string>(a.Publishers ?? Array.Empty<string>(), StringComparer.OrdinalIgnoreCase)
               .SetEquals(b.Publishers ?? Array.Empty<string>()) &&
           new HashSet<string>((a.Thumbprints ?? Array.Empty<string>()).Select(NormalizeThumbprint), StringComparer.OrdinalIgnoreCase)
               .SetEquals((b.Thumbprints ?? Array.Empty<string>()).Select(NormalizeThumbprint));

    /// <summary>
    /// True when <paramref name="publisher"/>, a name a valid signature carries, is on the trusted-publisher list and
    /// subject matching is on. Says nothing about any file: the caller has verified the signature.
    /// </summary>
    public bool IsAllowlistedPublisher(string publisher)
    {
        var allow = _allow;
        return allow.AllowSubjectMatch && !string.IsNullOrWhiteSpace(publisher) &&
               allow.Publishers.Any(p => string.Equals(p, publisher, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Resolve the image for a PID and evaluate it against the policy.</summary>
    public bool IsTrusted(int pid)
    {
        try { return TrustOfProcess(pid) == true; }
        catch (TimeoutException) { return false; }
    }

    /// <summary>
    /// Whether the image of the process running as <paramref name="pid"/> is trusted, or null when that process cannot be
    /// read: it has exited, or access to it is denied. Null says nothing about the file; the detection engine then judges
    /// the file the process's own events named instead (only where no standard user could have put it).
    /// The file is the one the kernel names, never the one the process names: that is a line in its own memory, which it can overwrite.
    /// One on another computer is not opened and not trusted. Throws <see cref="TimeoutException"/> while the file could not be read in
    /// time (<see cref="BoundedRead"/>): the caller treats the process as not trusted and asks again later.
    /// </summary>
    public bool? TrustOfProcess(int pid)
    {
        if (Response.ContainmentGuard.RunningImage(pid) is not { ImagePath: { Length: > 0 } path, CreatedUtc: var created }) return null;
        if (!BoundedRead.IsLocal(path)) return false;
        if (!BoundedRead.Try($"trust|{path}|{AllowlistVersion}|{pid}@{created.Ticks}", () => IsTrustedFile(path, new RunningImageFile(pid, created)), out bool trusted))
            throw new TimeoutException($"{path} could not be read in time");
        if (!trusted) return false;
        // Renamed while its file was read: what was read may be another file, put in its place.
        string? now = Response.ContainmentGuard.RunningImage(pid)?.ImagePath;
        return now is null || string.Equals(now, path, StringComparison.OrdinalIgnoreCase);
    }

    public bool IsTrustedFile(string path) => IsTrustedFile(path, null);

    /// <summary>With <paramref name="image"/> the signature counts only when it was read from the file that process was started from.</summary>
    private bool IsTrustedFile(string path, RunningImageFile? image)
    {
        var allow = _allow;
        try
        {
            if (!File.Exists(path)) return false;

            // Trust REQUIRES a cryptographically valid Authenticode chain. CreateFromSignedFile
            // only extracts the embedded signer cert; it does not prove the signature covers
            // this file's bytes. So without WinVerifyTrust an attacker can keep a trusted
            // cert's thumbprint/subject in a tampered binary. There is no setting that relaxes
            // this: the old requireValidChain flag never actually did (both matchers below
            // gate on chainOk regardless), so it was removed rather than left as a knob that
            // appeared to do something.
            var (chainOk, cert, _) = VerifyAndLoadSigner(path, allow.CheckRevocation, image);
            if (!chainOk || cert is null) { cert?.Dispose(); return false; }

            using (cert)
            {
                string thumb = cert.Thumbprint ?? "";
                string subject = cert.GetNameInfo(X509NameType.SimpleName, forIssuer: false) ?? "";

                if (allow.Thumbprints.Any(t =>
                        string.Equals(NormalizeThumbprint(t), thumb, StringComparison.OrdinalIgnoreCase)))
                    return true;

                if (allow.AllowSubjectMatch &&
                    !string.IsNullOrEmpty(subject) &&
                    allow.Publishers.Any(pub => string.Equals(pub, subject, StringComparison.OrdinalIgnoreCase)))
                    return true;

                return false;
            }
        }
        catch
        {
            return false;   // unsigned, tampered, or inaccessible
        }
    }

    /// <summary>
    /// The publisher a valid embedded Authenticode signature names, or null when the file has none, the
    /// chain does not verify, or the file cannot be read. No allowlist is consulted: this says who signed
    /// the file, not whether the operator trusts them. Revocation is not checked, which keeps the network
    /// off the detection path; that is the allowlist check's default too.
    /// </summary>
    public static string? PublisherOf(string path) => Inspect(path).Publisher;

    /// <summary>
    /// Who signed the file, or why that cannot be said. <see cref="SignatureState.NotSigned"/> only when the file
    /// carries no signature and no Windows catalog vouches for it; a signature that is there but does not verify,
    /// and a file that could not be read, are <see cref="SignatureState.Unverified"/>. The two are different things
    /// to tell a user: the antivirus on the owner's PC was listed as "unsigned" because its check failed.
    /// </summary>
    public static (SignatureState State, string? Publisher) Inspect(string path) => Inspect(path, null);

    /// <summary>With <paramref name="image"/>, a file that is not the one that process was started from is never verified.</summary>
    internal static (SignatureState State, string? Publisher) Inspect(string path, RunningImageFile? image)
    {
        try
        {
            var (ok, cert, present) = VerifyAndLoadSigner(path, checkRevocation: false, image);
            if (!ok || cert is null)
            {
                cert?.Dispose();
                return (present ? SignatureState.Unverified : SignatureState.NotSigned, null);
            }
            using (cert)
            {
                string subject = cert.GetNameInfo(X509NameType.SimpleName, forIssuer: false) ?? "";
                return (SignatureState.Signed, subject.Length > 0 ? subject : "an unnamed publisher");
            }
        }
        catch { return (SignatureState.Unverified, null); }
    }

    /// <summary>
    /// Verifies either an embedded PE Authenticode signature or a Windows security-catalog
    /// signature (used by most inbox System32 binaries such as notepad.exe, svchost.exe and cmd.exe)
    /// and returns the leaf signer certificate when valid. <c>Present</c> says whether there was a
    /// signature to check at all (or the file could not be read), when it did not verify.
    /// </summary>
    private static (bool Valid, X509Certificate2? Signer, bool Present) VerifyAndLoadSigner(string path, bool checkRevocation, RunningImageFile? image)
    {
        // What would be read here is the signature of another file than the one the path names.
        if (SafePaths.OpensAnotherFile(path)) return (false, null, true);
        // Gone, or on a drive that has gone away: nobody could look, which is not "unsigned".
        if (!File.Exists(path)) return (false, null, true);

        var (embedded, embeddedSigner) = VerifyEmbedded(path, checkRevocation, image);
        if (embedded == 0 && embeddedSigner is not null)
            return (true, embeddedSigner, true);
        embeddedSigner?.Dispose();

        var (valid, signer, catalogFound) = VerifyCatalogSigner(path, checkRevocation, image);
        if (valid) return (true, signer, true);
        signer?.Dispose();
        return (false, null, catalogFound || !NoSignature(embedded));
    }

    // WinVerifyTrust's answers for a file that carries no signature it could check, as opposed to one that failed.
    private const int TRUST_E_NOSIGNATURE = unchecked((int)0x800B0100);
    private const int TRUST_E_SUBJECT_FORM_UNKNOWN = unchecked((int)0x800B0003);
    private const int TRUST_E_PROVIDER_UNKNOWN = unchecked((int)0x800B0001);

    private static bool NoSignature(int result)
        => result is TRUST_E_NOSIGNATURE or TRUST_E_SUBJECT_FORM_UNKNOWN or TRUST_E_PROVIDER_UNKNOWN;

    /// <summary>
    /// The policy flags every WinVerifyTrust call here passes. Not WTD_SAFER_FLAG: that flag is for callers that
    /// implement Software Restriction Policies, which this does not, and with it WinVerifyTrust rejected the chains of
    /// every ESET binary on a PC where Windows itself (Get-AuthenticodeSignature, Explorer) reports them valid.
    /// </summary>
    internal static uint ProviderFlags(bool checkRevocation) => checkRevocation ? 0u : WTD_REVOCATION_CHECK_NONE;

    // Keep only hex digits so a pinned thumbprint copied from certmgr (which can carry
    // an invisible U+200E left-to-right mark, spaces, or colon separators) still matches
    // the raw uppercase hex returned by X509Certificate2.Thumbprint.
    private static string NormalizeThumbprint(string s)
        => new string(s.Where(Uri.IsHexDigit).ToArray());

    // ---- WinVerifyTrust interop ----

    /// <summary>
    /// Verifies the file's embedded signature using an open read handle and extracts the verified
    /// leaf signer directly from <c>hWVTStateData</c> before closing it, avoiding TOCTOU signer
    /// swaps and dual-signature mismatches.
    /// </summary>
    private static (int Result, X509Certificate2? Signer) VerifyEmbedded(string path, bool checkRevocation, RunningImageFile? image)
    {
        FileStream? fs = null;
        IntPtr pFile = IntPtr.Zero;
        try
        {
            fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (image?.Allows(fs.SafeFileHandle, path) == false) return (E_FAIL, null);
            var fileInfo = new WINTRUST_FILE_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
                pcwszFilePath = path,
                hFile = fs.SafeFileHandle.DangerousGetHandle(),
                pgKnownSubject = IntPtr.Zero
            };

            pFile = Marshal.AllocHGlobal((int)fileInfo.cbStruct);
            Marshal.StructureToPtr(fileInfo, pFile, false);

            var data = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                pPolicyCallbackData = IntPtr.Zero,
                pSIPClientData = IntPtr.Zero,
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = checkRevocation ? WTD_REVOKE_WHOLECHAIN : WTD_REVOKE_NONE,
                dwUnionChoice = WTD_CHOICE_FILE,
                pUnion = pFile,
                dwStateAction = WTD_STATEACTION_VERIFY,
                hWVTStateData = IntPtr.Zero,
                pwszURLReference = IntPtr.Zero,
                dwProvFlags = ProviderFlags(checkRevocation),
                dwUIContext = 0,
                pSignatureSettings = IntPtr.Zero
            };

            IntPtr pData = Marshal.AllocHGlobal((int)data.cbStruct);
            try
            {
                Marshal.StructureToPtr(data, pData, false);
                int result = WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, pData);
                X509Certificate2? signer = null;
                try
                {
                    data = Marshal.PtrToStructure<WINTRUST_DATA>(pData);
                    if (result == 0 && data.hWVTStateData != IntPtr.Zero)
                        signer = ExtractSignerFromStateData(data.hWVTStateData);
                }
                finally
                {
                    data.dwStateAction = WTD_STATEACTION_CLOSE;
                    Marshal.StructureToPtr(data, pData, false);
                    WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, pData);
                }

                return (result, signer);   // 0 == trusted
            }
            finally { Marshal.FreeHGlobal(pData); }
        }
        catch { return (E_FAIL, null); }   // could not be checked, which is not the same as not signed
        finally
        {
            if (pFile != IntPtr.Zero)
            {
                // Free the LPWStr that StructureToPtr marshaled inside the struct, then the block.
                Marshal.DestroyStructure<WINTRUST_FILE_INFO>(pFile);
                Marshal.FreeHGlobal(pFile);
            }
            fs?.Dispose();
        }
    }

    private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 =
        new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    private const uint WTD_UI_NONE = 2;
    private const uint WTD_REVOKE_NONE = 0;
    private const uint WTD_REVOKE_WHOLECHAIN = 1;
    private const uint WTD_CHOICE_FILE = 1;
    private const uint WTD_CHOICE_CATALOG = 2;
    private const uint WTD_STATEACTION_VERIFY = 1;
    private const uint WTD_STATEACTION_CLOSE = 2;
    private const uint WTD_REVOCATION_CHECK_NONE = 0x10;
    private const int E_FAIL = unchecked((int)0x80004005);

    /// <summary>The catalog signature, if any: <c>Found</c> when a catalog lists the file (or the file could not be read).</summary>
    private static (bool Valid, X509Certificate2? Signer, bool Found) VerifyCatalogSigner(string path, bool checkRevocation, RunningImageFile? image)
    {
        bool foundAny = false;
        // Prefer SHA-256 catalogs first, then fall back to legacy SHA-1 catalogs.
        foreach (string? algorithm in new string?[] { "SHA256", null })
        {
            var (valid, signer, found) = VerifyCatalogWithAlgorithm(path, algorithm, checkRevocation, image);
            if (valid) return (true, signer, true);
            signer?.Dispose();
            foundAny |= found;
        }
        return (false, null, foundAny);
    }

    private static (bool Valid, X509Certificate2? Signer, bool Found) VerifyCatalogWithAlgorithm(string path, string? algorithm, bool checkRevocation,
        RunningImageFile? image)
    {
        IntPtr hCatAdmin = IntPtr.Zero;
        IntPtr hCatInfo = IntPtr.Zero;
        bool found = false;
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (image?.Allows(fs.SafeFileHandle, path) == false) return (false, null, true);
            IntPtr hFile = fs.SafeFileHandle.DangerousGetHandle();

            bool acquired = algorithm is not null
                ? CryptCATAdminAcquireContext2(out hCatAdmin, IntPtr.Zero, algorithm, IntPtr.Zero, 0)
                : CryptCATAdminAcquireContext2(out hCatAdmin, IntPtr.Zero, null, IntPtr.Zero, 0) ||
                  CryptCATAdminAcquireContext(out hCatAdmin, IntPtr.Zero, 0);
            if (!acquired) return (false, null, false);

            uint hashLen = 0;
            // The size query returns FALSE with ERROR_INSUFFICIENT_BUFFER and fills hashLen when V2 succeeds.
            bool okV2 = CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref hashLen, null, 0);
            bool useV2 = okV2 || hashLen > 0;
            if (!useV2)
            {
                if (algorithm is not null) return (false, null, false);
                CryptCATAdminCalcHashFromFileHandle(hFile, ref hashLen, null, 0);
            }
            if (hashLen == 0 || hashLen > 512) return (false, null, false);

            byte[] hash = new byte[hashLen];
            bool hashed = useV2
                ? CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref hashLen, hash, 0)
                : CryptCATAdminCalcHashFromFileHandle(hFile, ref hashLen, hash, 0);
            if (!hashed || hashLen == 0) return (false, null, false);

            string memberTag = Convert.ToHexString(hash.AsSpan(0, (int)hashLen));
            var hHash = GCHandle.Alloc(hash, GCHandleType.Pinned);
            try
            {
                IntPtr pHash = hHash.AddrOfPinnedObject();
                while (true)
                {
                    // CryptCATAdminEnumCatalogFromHash releases the previous hCatInfo automatically.
                    hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, pHash, hashLen, 0, ref hCatInfo);
                    if (hCatInfo == IntPtr.Zero) break;
                    found = true;

                    var info = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>(), wszCatalogFilePath = "" };
                    if (!CryptCATCatalogInfoFromContext(hCatInfo, ref info, 0) || string.IsNullOrEmpty(info.wszCatalogFilePath))
                        continue;

                    var (catValid, catSigner) = CatalogChainIsValid(info.wszCatalogFilePath, memberTag, path, hFile, pHash, hashLen, hCatAdmin, checkRevocation);
                    if (catValid && catSigner is not null)
                    {
                        CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
                        hCatInfo = IntPtr.Zero;
                        return (true, catSigner, true);
                    }
                    catSigner?.Dispose();
                }
            }
            finally { hHash.Free(); }

            return (false, null, found);
        }
        catch { return (false, null, true); }   // could not be read or checked: not the same as unsigned
        finally
        {
            if (hCatInfo != IntPtr.Zero && hCatAdmin != IntPtr.Zero)
                CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
            if (hCatAdmin != IntPtr.Zero)
                CryptCATAdminReleaseContext(hCatAdmin, 0);
        }
    }

    private static (bool Valid, X509Certificate2? Signer) CatalogChainIsValid(string catalogPath, string memberTag, string memberFilePath,
        IntPtr hMemberFile, IntPtr pbHash, uint cbHash, IntPtr hCatAdmin, bool checkRevocation)
    {
        var catInfo = new WINTRUST_CATALOG_INFO
        {
            cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
            dwCatalogVersion = 0,
            pcwszCatalogFilePath = catalogPath,
            pcwszMemberTag = memberTag,
            pcwszMemberFilePath = memberFilePath,
            hMemberFile = hMemberFile,
            pbCalculatedFileHash = pbHash,
            cbCalculatedFileHash = cbHash,
            pcCatalogContext = IntPtr.Zero,
            hCatAdmin = hCatAdmin
        };

        IntPtr pCat = Marshal.AllocHGlobal((int)catInfo.cbStruct);
        try
        {
            Marshal.StructureToPtr(catInfo, pCat, false);

            var data = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = WTD_UI_NONE,
                fdwRevocationChecks = checkRevocation ? WTD_REVOKE_WHOLECHAIN : WTD_REVOKE_NONE,
                dwUnionChoice = WTD_CHOICE_CATALOG,
                pUnion = pCat,
                dwStateAction = WTD_STATEACTION_VERIFY,
                dwProvFlags = ProviderFlags(checkRevocation)
            };

            IntPtr pData = Marshal.AllocHGlobal((int)data.cbStruct);
            try
            {
                Marshal.StructureToPtr(data, pData, false);
                int result = WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, pData);
                X509Certificate2? signer = null;
                try
                {
                    data = Marshal.PtrToStructure<WINTRUST_DATA>(pData);
                    if (result == 0 && data.hWVTStateData != IntPtr.Zero)
                        signer = ExtractSignerFromStateData(data.hWVTStateData);
                }
                finally
                {
                    data.dwStateAction = WTD_STATEACTION_CLOSE;
                    Marshal.StructureToPtr(data, pData, false);
                    WinVerifyTrust(IntPtr.Zero, WINTRUST_ACTION_GENERIC_VERIFY_V2, pData);
                }

                return (result == 0, signer);
            }
            finally { Marshal.FreeHGlobal(pData); }
        }
        catch { return (false, null); }
        finally
        {
            Marshal.DestroyStructure<WINTRUST_CATALOG_INFO>(pCat);
            Marshal.FreeHGlobal(pCat);
        }
    }

    private static X509Certificate2? ExtractSignerFromStateData(IntPtr stateData)
    {
        IntPtr pProvData = WTHelperProvDataFromStateData(stateData);
        if (pProvData == IntPtr.Zero) return null;
        IntPtr pSigner = WTHelperGetProvSignerFromChain(pProvData, 0, false, 0);
        if (pSigner == IntPtr.Zero) return null;
        IntPtr pCert = WTHelperGetProvCertFromChain(pSigner, 0);
        if (pCert == IntPtr.Zero) return null;
        var provCert = Marshal.PtrToStructure<CRYPT_PROVIDER_CERT>(pCert);
        return provCert.pCert == IntPtr.Zero ? null : new X509Certificate2(provCert.pCert);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CRYPT_PROVIDER_CERT
    {
        public uint cbStruct;
        public IntPtr pCert;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pUnion;              // -> WINTRUST_FILE_INFO for WTD_CHOICE_FILE
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CATALOG_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string wszCatalogFilePath;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_CATALOG_INFO
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszCatalogFilePath;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberTag;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberFilePath;
        public IntPtr hMemberFile;
        public IntPtr pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public IntPtr pcCatalogContext;
        public IntPtr hCatAdmin;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WinVerifyTrust(IntPtr hwnd,
        [MarshalAs(UnmanagedType.LPStruct)] Guid pgActionID, IntPtr pWVTData);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr WTHelperProvDataFromStateData(IntPtr hStateData);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr pProvData, uint idxSigner,
        [MarshalAs(UnmanagedType.Bool)] bool fCounterSigner, uint idxCounterSigner);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr pSgnr, uint idxCert);

    [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CryptCATAdminAcquireContext2(out IntPtr phCatAdmin, IntPtr pgSubsystem,
        string? pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CryptCATAdminAcquireContext(out IntPtr phCatAdmin, IntPtr pgSubsystem, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, IntPtr hFile,
        ref uint pcbHash, [Out] byte[]? pbHash, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle(IntPtr hFile,
        ref uint pcbHash, [Out] byte[]? pbHash, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, IntPtr pbHash,
        uint cbHash, uint dwFlags, ref IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CATALOG_INFO psCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);
}
