<#
.SYNOPSIS
  Build, test, and package a self-contained BruceEDR release for Windows x64.

.DESCRIPTION
  Produces, in artifacts/:
    BruceEDR-v<version>-win-x64.zip  single-file, self-contained BruceEDR.Gui.exe (the
                                     desktop app) and BruceEDR.exe (the agent), side by side
                                     with the config, rules and docs
    BruceEDR-v<version>-win-x64.msi  the same files as an installer (installer/Package.wxs)
  No .NET runtime is required on the target. Both are built from one staged folder that
  has passed the self-test, so the zip and the MSI ship exactly what was tested.

.PARAMETER Version
  Release version (x.y.z). Defaults to the <Version> in Directory.Build.props.

.PARAMETER AllowDirty
  Package a tree with uncommitted or untracked files. For a trial build only: whatever lies in rules, docs and the
  other folders is shipped, so a release is built from exactly what is committed.

.EXAMPLE
  ./publish-release.ps1 -Version 3.2.0
#>
[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$Rid     = "win-x64",
    [switch]$AllowDirty
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
if (-not $Version) {
    $Version = ([xml](Get-Content (Join-Path $root "Directory.Build.props"))).Project.PropertyGroup.Version
}
# MSI product versions are numeric; fail now, not after the build, tests and publish.
if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "Version '$Version' must be x.y.z" }
$name = "BruceEDR-v$Version-$Rid"
$artifacts = Join-Path $root "artifacts"
$stage = Join-Path $artifacts $name

Write-Host "== BruceEDR release $Version ($Rid) ==" -ForegroundColor Cyan

# The packages of an earlier run go first: a run that stops half way must not leave them looking like its result.
$zip = Join-Path $artifacts "$name.zip"
$msi = Join-Path $artifacts "$name.msi"
foreach ($old in $zip, $msi) { if (Test-Path $old) { Remove-Item $old -Force } }

if (-not $AllowDirty) {
    $dirty = @(git -C $root status --porcelain)
    if ($LASTEXITCODE -ne 0) { throw "git status failed, so it is not known whether the tree is clean (-AllowDirty skips this)" }
    if ($dirty.Count -gt 0) { throw "the tree has uncommitted or untracked files, which would be shipped (-AllowDirty packages them anyway):`n$($dirty -join "`n")" }
}

# Clean prior artifacts
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $stage | Out-Null

# 1) Gate on a clean build + green tests
Write-Host "-- build + test" -ForegroundColor Cyan
dotnet build "$root/BruceEDR.sln" -c Release --nologo "-p:Version=$Version"
if ($LASTEXITCODE -ne 0) { throw "build failed" }
dotnet test "$root/tests/BruceEDR.Tests/BruceEDR.Tests.csproj" -c Release --nologo "-p:Version=$Version"
if ($LASTEXITCODE -ne 0) { throw "tests failed" }

$common = @(
    "-c", "Release", "-r", $Rid,
    "--self-contained", "true",
    "-p:PublishSingleFile=true",
    "-p:EnableCompressionInSingleFile=true",
    "-p:DebugType=none",
    "-p:Version=$Version"
)

# 2) Publish the console agent (single self-contained exe)
Write-Host "-- publish console" -ForegroundColor Cyan
$conOut = Join-Path $artifacts "_console"
if (Test-Path $conOut) { Remove-Item $conOut -Recurse -Force }
dotnet publish "$root/BruceEDR.csproj" @common -o $conOut
if ($LASTEXITCODE -ne 0) { throw "console publish failed" }

# 3) Publish the WPF desktop app
Write-Host "-- publish gui" -ForegroundColor Cyan
$guiOut = Join-Path $artifacts "_gui"
if (Test-Path $guiOut) { Remove-Item $guiOut -Recurse -Force }
dotnet publish "$root/gui/BruceEDR.Gui/BruceEDR.Gui.csproj" @common -o $guiOut
if ($LASTEXITCODE -ne 0) { throw "gui publish failed" }

# 4) Stage: both exes side by side, plus config/rules/docs. They must share one folder:
#    each reads bruce.config.json and rules/ from its own directory, and a GUI in a gui/
#    subfolder silently ran on built-in defaults with no rule packs.
Write-Host "-- stage" -ForegroundColor Cyan
Copy-Item (Join-Path $conOut "BruceEDR.exe") $stage -Force
Copy-Item (Join-Path $guiOut "BruceEDR.Gui.exe") $stage -Force
# Single-file publish does not bundle native libraries, and WPF needs its own beside the
# exe (wpfgfx_cor3, PresentationNative_cor3, ...). Copying only the exe shipped a desktop
# app that could not start. Not IncludeNativeLibrariesForSelfExtract: that unpacks DLLs
# into a user-writable temp folder, which an elevated app must not load from.
Get-ChildItem $guiOut -Filter *.dll | Copy-Item -Destination $stage -Force
foreach ($native in "wpfgfx_cor3.dll", "PresentationNative_cor3.dll") {
    if (-not (Test-Path (Join-Path $stage $native))) { throw "staged desktop app is missing $native" }
}

Copy-Item (Join-Path $root "bruce.config.json") $stage -Force
# rules/ carries both the YARA samples and the JSON detection packs the agent loads at
# startup; Replay/scenarios and intel/feeds are what make --selftest and the intel feature
# work out of the box in the shipped layout.
Copy-Item (Join-Path $root "rules") (Join-Path $stage "rules") -Recurse -Force
# safe-processes/ is what keeps containment off WMI, VMware Tools and the like
# (response.safeProcessesPath); without it the agent runs with no lists at all.
Copy-Item (Join-Path $root "safe-processes") (Join-Path $stage "safe-processes") -Recurse -Force
# integrations/security-vendors.json names the publishers of other security products, whose programs
# containment never touches (integrations.securityProducts.vendorsPath).
New-Item -ItemType Directory -Force -Path (Join-Path $stage "integrations") | Out-Null
Copy-Item (Join-Path $root "integrations/security-vendors.json") (Join-Path $stage "integrations") -Force
# scout/ holds Scout's starter rules, every one a dry run (scout.loadStarterRules). On Windows the data folder
# scout/ and the source folder Scout/ are one folder, so copy the rules file only, never the *.cs next to it.
New-Item -ItemType Directory -Force -Path (Join-Path $stage "scout") | Out-Null
Copy-Item (Join-Path $root "scout/starter-rules.json") (Join-Path $stage "scout") -Force
$scoutStray = Get-ChildItem (Join-Path $stage "scout") -File | Where-Object Name -ne "starter-rules.json"
if ($scoutStray) { throw "staged scout folder holds more than the starter rules: $($scoutStray.Name -join ', ')" }
New-Item -ItemType Directory -Force -Path (Join-Path $stage "Replay") | Out-Null
Copy-Item (Join-Path $root "Replay/scenarios") (Join-Path $stage "Replay/scenarios") -Recurse -Force
# Education/lessons holds the lessons the Learn page and --lessons read. Copy that subfolder only: the Education
# folder beside it holds source files, and a release without the lessons is a bug, not a smaller release.
if (-not (Test-Path (Join-Path $root "Education/lessons"))) { throw "Education/lessons is missing: the release would ship no lessons" }
New-Item -ItemType Directory -Force -Path (Join-Path $stage "Education") | Out-Null
Copy-Item (Join-Path $root "Education/lessons") (Join-Path $stage "Education/lessons") -Recurse -Force
# The rule-writing challenges (--rule-challenge): the definitions here, their replays are under Replay/scenarios/challenges above.
Copy-Item (Join-Path $root "Education/challenges") (Join-Path $stage "Education/challenges") -Recurse -Force
New-Item -ItemType Directory -Force -Path (Join-Path $stage "intel") | Out-Null
Copy-Item (Join-Path $root "intel/feeds") (Join-Path $stage "intel/feeds") -Recurse -Force
# intel/geo is what the GUI's Network map resolves addresses against. Without it the tab
# degrades to "map data missing" -- shipping the feature but not its data.
# By name: a refresh of the data leaves about 25 MB of raw downloads in intel/geo/.cache.
New-Item -ItemType Directory -Force -Path (Join-Path $stage "intel/geo") | Out-Null
foreach ($geo in "README.md","countries.csv","ipv4-country.bin","world.txt") {
    Copy-Item (Join-Path $root "intel/geo/$geo") (Join-Path $stage "intel/geo") -Force
}

foreach ($doc in "README.md","LICENSE","GETTING_STARTED.md") {
    Copy-Item (Join-Path $root $doc) $stage -Force
}
Copy-Item (Join-Path $root "docs") (Join-Path $stage "docs") -Recurse -Force
# integrations/siem holds the SIEM content docs/SIEM.md points at (Splunk, Elastic, Sentinel, Wazuh) and the
# generated sample events. Only that subfolder is copied here; other integrations files are staged by their owners.
New-Item -ItemType Directory -Force -Path (Join-Path $stage "integrations") | Out-Null
Copy-Item (Join-Path $root "integrations/siem") (Join-Path $stage "integrations/siem") -Recurse -Force

# All three apphosts share the same win-x64 runtime. Only runtime assets and
# companion entrypoints belong here. The sole config lives beside the core.
$companions = Join-Path $stage "companions"
New-Item -ItemType Directory -Path $companions -Force | Out-Null
foreach ($unit in "Scout","Forwarder","AvBridge") {
    $project = Join-Path $root "Companions/BruceEDR.$unit/BruceEDR.$unit.csproj"
    $publish = Join-Path $artifacts "_publish-$unit"
    if (Test-Path $publish) { Remove-Item -LiteralPath $publish -Recurse -Force }
    dotnet publish $project -c Release -r $Rid --self-contained true -p:PublishSingleFile=false -p:DebugType=none "-p:Version=$Version" -o $publish
    if ($LASTEXITCODE -ne 0) { throw "Could not publish $unit" }
    foreach ($f in Get-ChildItem -LiteralPath $publish -File) {
        if ($f.Name -in 'BruceEDR.exe','createdump.exe','bruce.config.json','BruceEDR.runtimeconfig.json','BruceEDR.deps.json') { continue }
        if ($f.Extension -notin '.dll','.exe' -and $f.Name -notmatch '^BruceEDR\.(Scout|Forwarder|AvBridge)\.(runtimeconfig|deps)\.json$') { continue }
        $target = Join-Path $companions $f.Name
        if (Test-Path $target) {
            if ((Get-FileHash $target).Hash -ne (Get-FileHash $f.FullName).Hash) { throw "Conflicting runtime file $target" }
        } else { Copy-Item -LiteralPath $f.FullName -Destination $target }
    }
    Remove-Item -LiteralPath $publish -Recurse -Force
}
Copy-Item "$root/installer/Companions.txt" "$companions/README.txt"

# 4b) Gate the release on the packaged content actually working. This runs the shipped
#     exe against the shipped rules and scenarios, so a rule pack that got left out of the
#     zip fails the build rather than the user's first run.
Write-Host "-- self-test the staged build" -ForegroundColor Cyan
& (Join-Path $stage "BruceEDR.exe") --selftest
if ($LASTEXITCODE -ne 0) { throw "self-test failed against the staged release" }
# Each companion starts from the shared runtime staged beside it, so a file left out of that folder shows here.
foreach ($unit in "Scout","Forwarder","AvBridge") {
    & (Join-Path $companions "BruceEDR.$unit.exe") --version
    if ($LASTEXITCODE -ne 0) { throw "the staged BruceEDR.$unit.exe does not start (exit $LASTEXITCODE)" }
}

# 5) Zip
#    Not Compress-Archive: it writes entry names with backslash separators, which Windows
#    and .NET happen to accept but Info-ZIP unzip on Linux/macOS (and many archive
#    libraries) treat as literal filename characters -- extracting the release as a flat
#    pile of files with names like "rules\detection\x.json". ZipFile.CreateFromDirectory writes the
#    forward slashes the zip spec calls for, so the layout survives on every platform.
Write-Host "-- zip" -ForegroundColor Cyan
if (-not ('System.IO.Compression.ZipFile' -as [type])) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
}
[System.IO.Compression.ZipFile]::CreateFromDirectory(
    $stage, $zip, [System.IO.Compression.CompressionLevel]::Optimal, $false)
# Windows PowerShell 5.1 runs this on .NET Framework, whose ZipFile still writes backslashes.
$archive = [System.IO.Compression.ZipFile]::OpenRead($zip)
try { $bad = @($archive.Entries | Where-Object { $_.FullName.Contains('\') }).Count }
finally { $archive.Dispose() }
if ($bad -gt 0) {
    Remove-Item $zip -Force
    throw "$bad zip entries use backslash separators; run this script under PowerShell 7 (pwsh)"
}

# 6) MSI from the same staged folder.
Write-Host "-- msi" -ForegroundColor Cyan
$msiOut = Join-Path $artifacts "_msi"
if (Test-Path $msiOut) { Remove-Item $msiOut -Recurse -Force }
# --no-incremental: a re-run after a failed validation must validate again, not report
# the stale MSI the failed run left behind as up to date.
Remove-Item (Join-Path $root "installer/obj") -Recurse -Force -ErrorAction SilentlyContinue
dotnet build "$root/installer/BruceEDR.Installer.wixproj" -c Release --nologo --no-incremental `
    "-p:Version=$Version" "-p:StageDir=$stage" -o $msiOut
if ($LASTEXITCODE -ne 0) { throw "msi build failed" }
# WiX puts it in a folder named after the culture of installer/Package.en-us.wxl.
Copy-Item (Join-Path $msiOut "en-us/$name.msi") $msi -Force

foreach ($package in $zip,$msi) {
    $growth = (Get-Item $package).Length - 106168320
    Write-Host ("{0} grows by {1:N1} MiB over the 3.8.0 MSI" -f $package, ($growth / 1MB))
    if ($growth -gt 60MB) { throw "Companion package growth exceeds 60 MiB" }
}
# cleanup intermediate publish dirs
Remove-Item $conOut,$guiOut,$msiOut -Recurse -Force -ErrorAction SilentlyContinue

foreach ($f in $zip, $msi) {
    Write-Host ("== done: {0} ({1:N1} MB) ==" -f $f, ((Get-Item $f).Length / 1MB)) -ForegroundColor Green
}
