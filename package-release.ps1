param([string]$Version = "1.0.0")

$Version = $Version -creplace '\Av', ''
if ($Version -cnotmatch '\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z') {
    [Console]::Error.WriteLine('Version must be X.Y.Z or vX.Y.Z.')
    exit 1
}

$ErrorActionPreference = 'Stop'
$phase = 'input validation'
$status = 1
$stage = $null
$promotionLock = $null
$outputs = @()
try {
    $staticNames = 'AntigravityQuota.cs', 'quota.ico', 'show-quota.ps1', 'README.md', 'LICENSE'
    foreach ($name in $staticNames) {
        if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot $name) -PathType Leaf)) {
            [Console]::Error.WriteLine("Missing required input: $name")
            throw 'Missing release input.'
        }
    }

    $phase = 'compiler discovery'
    $fw = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319'
    $csc = Join-Path $fw 'csc.exe'
    if (-not (Test-Path -LiteralPath $csc -PathType Leaf)) {
        $fw = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319'
        $csc = Join-Path $fw 'csc.exe'
    }
    if (-not (Test-Path -LiteralPath $csc -PathType Leaf)) {
        [Console]::Error.WriteLine('Neither .NET Framework compiler was found at %WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe or %WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe.')
        throw 'Missing compiler.'
    }

    $phase = 'staging'
    $id = [Guid]::NewGuid().ToString('N')
    $stage = Join-Path ([IO.Path]::GetTempPath()) ('agq-release-' + $id)
    $payload = Join-Path $stage 'payload'
    [void][IO.Directory]::CreateDirectory($payload)
    $exeName = 'AntigravityQuota.exe'
    $zipName = "AntigravityQuota-v$Version-win-x64.zip"
    $manifestName = 'SHA256SUMS.txt'
    $stagedExe = Join-Path $payload $exeName
    $stagedZip = Join-Path $stage $zipName
    $stagedManifest = Join-Path $stage $manifestName
    $source = Join-Path $stage 'AntigravityQuota.cs'
    $icon = Join-Path $stage 'quota.ico'
    [IO.File]::Copy((Join-Path $PSScriptRoot 'AntigravityQuota.cs'), $source)
    [IO.File]::Copy((Join-Path $PSScriptRoot 'quota.ico'), $icon)

    $phase = 'compilation'
    $cscArgs = @(
        '/nologo', '/target:winexe', '/optimize+', '/warn:4', '/warnaserror+', '/codepage:65001', '/langversion:5',
        '/platform:x64',
        "/win32icon:$icon",
        "/out:$stagedExe",
        "/r:$fw\System.Net.Http.dll",
        "/r:$fw\System.Xaml.dll",
        "/r:$fw\System.Web.Extensions.dll",
        "/r:$fw\System.Drawing.dll",
        "/r:$fw\System.Windows.Forms.dll",
        "/r:$fw\WPF\PresentationFramework.dll",
        "/r:$fw\WPF\PresentationCore.dll",
        "/r:$fw\WPF\WindowsBase.dll",
        $source
    )
    & $csc @cscArgs
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $stagedExe -PathType Leaf)) {
        throw 'Compiler failed.'
    }

    $phase = 'self-test'
    [Console]::OutputEncoding = [Text.Encoding]::UTF8
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $stagedExe
    $psi.Arguments = '--self-test'
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [Text.Encoding]::UTF8
    $proc = [System.Diagnostics.Process]::Start($psi)
    try {
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        [System.Threading.Tasks.Task]::WaitAll(@($outTask, $errTask))
        $proc.WaitForExit()
        $stdout = [string]$outTask.GetAwaiter().GetResult()
        $stderr = [string]$errTask.GetAwaiter().GetResult()
        [Console]::Out.Write($stdout)
        [Console]::Error.Write($stderr)
        if ($proc.ExitCode -ne 0 -or ($stdout -split '\r\n|\n|\r') -cnotcontains 'SELFTEST_ALL_PASSED=TRUE') {
            throw 'Self-test failed.'
        }
    }
    finally {
        $proc.Dispose()
    }

    $phase = 'ZIP creation'
    [IO.File]::Copy($source, (Join-Path $payload 'AntigravityQuota.cs'))
    [IO.File]::Copy($icon, (Join-Path $payload 'quota.ico'))
    foreach ($name in 'show-quota.ps1', 'README.md', 'LICENSE') {
        [IO.File]::Copy((Join-Path $PSScriptRoot $name), (Join-Path $payload $name))
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($payload, $stagedZip)

    $phase = 'checksum manifest'
    $zipHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $stagedZip).Hash.ToLowerInvariant()
    $exeHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $stagedExe).Hash.ToLowerInvariant()
    $manifest = "$zipHash  $zipName", "$exeHash  $exeName", '' -join [char]10
    [IO.File]::WriteAllText($stagedManifest, $manifest, (New-Object System.Text.UTF8Encoding($false)))

    $phase = 'promotion lock'
    $promotionLock = [IO.FileStream]::new(
        (Join-Path $PSScriptRoot '.package-release.tmp.lock'),
        [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None,
        4096, [IO.FileOptions]::DeleteOnClose)

    $phase = 'promotion preparation'
    $dist = Join-Path $PSScriptRoot 'dist'
    [void][IO.Directory]::CreateDirectory($dist)
    $sources = $stagedZip, $stagedExe, $stagedManifest
    $names = $zipName, $exeName, $manifestName
    for ($i = 0; $i -lt $names.Count; $i++) {
        $target = Join-Path $dist $names[$i]
        $output = @{
            Name = $names[$i]
            Target = $target
            Pending = "$target.tmp.$id"
            Backup = "$target.tmp.$id.backup"
            Created = $false
            KeepBackup = $false
        }
        $outputs += $output
        [IO.File]::Copy($sources[$i], $output.Pending)
    }

    $phase = 'promotion'
    try {
        foreach ($output in $outputs) {
            if ([IO.File]::Exists($output.Target)) {
                [IO.File]::Replace($output.Pending, $output.Target, $output.Backup)
            }
            else {
                [IO.File]::Move($output.Pending, $output.Target)
                $output.Created = $true
            }
        }
        foreach ($output in $outputs) {
            if (-not [IO.File]::Exists($output.Target)) {
                throw 'A promoted output is missing.'
            }
        }
    }
    catch {
        for ($i = $outputs.Count - 1; $i -ge 0; $i--) {
            $output = $outputs[$i]
            try {
                if ([IO.File]::Exists($output.Backup)) {
                    if ([IO.File]::Exists($output.Target)) {
                        [IO.File]::Replace($output.Backup, $output.Target, [NullString]::Value)
                    }
                    else {
                        [IO.File]::Move($output.Backup, $output.Target)
                    }
                }
                elseif ($output.Created) {
                    [IO.File]::Delete($output.Target)
                }
            }
            catch {
                $output.KeepBackup = $true
                [Console]::Error.WriteLine("Rollback failed for $($output.Name). Recovery backup, if present: $([IO.Path]::GetFileName($output.Backup))")
            }
        }
        throw
    }
    $status = 0
}
catch {
    [Console]::Error.WriteLine("Release packaging failed during $phase.")
}
finally {
    foreach ($output in $outputs) {
        $temporaryPaths = @($output.Pending)
        if (-not $output.KeepBackup) { $temporaryPaths += $output.Backup }
        foreach ($path in $temporaryPaths) {
            try {
                if (Test-Path -LiteralPath $path -PathType Leaf) {
                    Remove-Item -LiteralPath $path -Force
                }
            }
            catch {
                [Console]::Error.WriteLine("Release packaging failed during promotion cleanup for $($output.Name).")
                $status = 1
            }
        }
    }
    if ($null -ne $promotionLock) {
        $promotionLock.Dispose()
    }
    if ($null -ne $stage) {
        try {
            if ([IO.Directory]::Exists($stage)) { [IO.Directory]::Delete($stage, $true) }
        }
        catch {
            [Console]::Error.WriteLine('Release packaging failed during staging cleanup.')
            $status = 1
        }
    }
}
exit $status
