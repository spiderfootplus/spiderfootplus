# Install Spiderfootplus (spiderfootplus.exe) from a GitHub release on Windows.
#
#   irm https://github.com/spiderfootplus/spiderfootplus/releases/latest/download/install.ps1 | iex
#
# Environment:
#   SPIDERFOOTPLUS_VERSION      release tag to install, e.g. v0.1.0 (default: latest)
#   SPIDERFOOTPLUS_INSTALL_DIR  where to put the binary (default: %LOCALAPPDATA%\Programs\spiderfootplus)
#   SPIDERFOOTPLUS_REPO         owner/repo to download from
#   SPIDERFOOTPLUS_RELEASE_BASE download from this URL instead of GitHub (mirrors)
#
# The download is checked against the release's SHA256SUMS before install,
# and the install folder is added to your user PATH.

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# A setting from SPIDERFOOTPLUS_<name>, else $default.
function Get-Setting($name, $default) {
    $v = [Environment]::GetEnvironmentVariable('SPIDERFOOTPLUS_' + $name)
    if ($v) { return $v }
    return $default
}

$repo = Get-Setting 'REPO' 'spiderfootplus/spiderfootplus'
$version = Get-Setting 'VERSION' 'latest'
$dest = Get-Setting 'INSTALL_DIR' (Join-Path $env:LOCALAPPDATA 'Programs\spiderfootplus')
$releaseBase = Get-Setting 'RELEASE_BASE' $null

if ($releaseBase) {
    $base = $releaseBase
} elseif ($version -eq 'latest') {
    $base = "https://github.com/$repo/releases/latest/download"
} else {
    $base = "https://github.com/$repo/releases/download/$version"
}

if (-not [Environment]::Is64BitOperatingSystem) {
    throw 'Spiderfootplus ships 64-bit Windows binaries only.'
}

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("spiderfootplus-" + [Guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS" -OutFile (Join-Path $tmp 'SHA256SUMS')
    $sums = @{}
    foreach ($line in Get-Content (Join-Path $tmp 'SHA256SUMS')) {
        $parts = $line -split '\s+', 2
        if ($parts.Count -eq 2) { $sums[$parts[1].TrimStart('*')] = $parts[0].ToLower() }
    }

    $asset = 'spiderfootplus-x86_64-pc-windows-msvc.zip'
    if (-not $sums.ContainsKey($asset)) { throw 'no Windows archive is listed in SHA256SUMS' }
    $want = $sums[$asset]

    Write-Host "downloading $asset"
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$asset" -OutFile (Join-Path $tmp $asset)
    $got = (Get-FileHash -Algorithm SHA256 (Join-Path $tmp $asset)).Hash.ToLower()
    if ($want -ne $got) { throw "checksum mismatch for $asset (expected $want, got $got); not installing" }
    Write-Host 'checksum ok'

    Expand-Archive -Path (Join-Path $tmp $asset) -DestinationPath (Join-Path $tmp 'x') -Force
    New-Item -ItemType Directory -Path $dest -Force | Out-Null
    Copy-Item (Join-Path $tmp 'x\spiderfootplus.exe') (Join-Path $dest 'spiderfootplus.exe') -Force
} finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}

$exe = Join-Path $dest 'spiderfootplus.exe'
Write-Host ("installed " + (& $exe --version) + " to $exe")

$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$entries = @($userPath -split ';' | Where-Object { $_ })
if ($entries -notcontains $dest) {
    [Environment]::SetEnvironmentVariable('Path', (($entries + $dest) -join ';'), 'User')
    $env:Path = "$env:Path;$dest"
    Write-Host "added $dest to your user PATH (open a new terminal to pick it up)"
}
