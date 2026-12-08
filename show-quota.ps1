param(
    [switch]$NoPause,
    [switch]$TestGuiInit
)

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

$scriptDir = $PSScriptRoot
$csPath    = Join-Path $scriptDir "AntigravityQuota.cs"
$icoPath   = Join-Path $scriptDir "quota.ico"
$exePath   = Join-Path $scriptDir "AntigravityQuota.exe"

$hasSource = Test-Path -LiteralPath $csPath -PathType Leaf
$needsBuild = -not (Test-Path -LiteralPath $exePath -PathType Leaf)
if ($needsBuild -and -not $hasSource) {
    [Console]::Error.WriteLine('AntigravityQuota.exe and AntigravityQuota.cs are missing.')
    exit 1
}
if (-not $needsBuild -and $hasSource) {
    if ((Get-Item -LiteralPath $csPath).LastWriteTimeUtc -gt (Get-Item -LiteralPath $exePath).LastWriteTimeUtc) {
        $needsBuild = $true
    }
}

if ($needsBuild) {
    $fw  = Join-Path $env:WINDIR "Microsoft.NET\Framework64\v4.0.30319"
    $csc = Join-Path $fw "csc.exe"
    if (-not (Test-Path -LiteralPath $csc -PathType Leaf)) {
        $fw = Join-Path $env:WINDIR "Microsoft.NET\Framework\v4.0.30319"
        $csc = Join-Path $fw "csc.exe"
    }
    if (-not (Test-Path -LiteralPath $csc -PathType Leaf)) {
        [Console]::Error.WriteLine('Neither .NET Framework compiler was found at %WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe or %WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe.')
        exit 1
    }
    $cscArgs = @(
        "/nologo", "/target:winexe", "/optimize+", "/warn:4", "/warnaserror+", "/codepage:65001", "/langversion:5",
        "/out:$exePath",
        "/r:$fw\System.Net.Http.dll",
        "/r:$fw\System.Xaml.dll",
        "/r:$fw\System.Web.Extensions.dll",
        "/r:$fw\System.Drawing.dll",
        "/r:$fw\System.Windows.Forms.dll",
        "/r:$fw\WPF\PresentationFramework.dll",
        "/r:$fw\WPF\PresentationCore.dll",
        "/r:$fw\WPF\WindowsBase.dll"
    )
    if (Test-Path -LiteralPath $icoPath -PathType Leaf) {
        $cscArgs += "/win32icon:$icoPath"
    }
    $cscArgs += $csPath
    & $csc @cscArgs
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}

function Invoke-QuotaExeRedirected([string]$Flag) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exePath
    $psi.Arguments = $Flag
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8

    try {
        $proc = [System.Diagnostics.Process]::Start($psi)
        if ($null -eq $proc) { throw 'No process started.' }
    }
    catch {
        [Console]::Error.WriteLine('Failed to start AntigravityQuota.exe.')
        exit 1
    }
    try {
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        [System.Threading.Tasks.Task]::WaitAll(@($outTask, $errTask))
        $proc.WaitForExit()
        $code = $proc.ExitCode
        $stdOut = [string]$outTask.GetAwaiter().GetResult()
        $stdErr = [string]$errTask.GetAwaiter().GetResult()
    }
    finally {
        $proc.Dispose()
    }

    if (-not [string]::IsNullOrEmpty($stdOut)) {
        [Console]::Out.Write($stdOut)
    }
    if (-not [string]::IsNullOrEmpty($stdErr)) {
        [Console]::Error.Write($stdErr)
    }
    exit $code
}

if ($TestGuiInit) {
    Invoke-QuotaExeRedirected "--self-test"
}

if ($NoPause) {
    Invoke-QuotaExeRedirected "--no-pause"
}

try {
    Start-Process -FilePath $exePath -ErrorAction Stop
}
catch {
    [Console]::Error.WriteLine('Failed to start AntigravityQuota.exe.')
    exit 1
}
exit 0
