$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

function Get-SymbioteSetting([string]$Name, [string]$Default) {
    $value = [Environment]::GetEnvironmentVariable($Name)
    if ([string]::IsNullOrWhiteSpace($value)) { return $Default }
    return $value
}

function Write-Symbiote([string]$Text, [string]$Tone = 'txt') {
    $e = [char]27
    $colors = @{ lit = "$e[1;38;2;168;85;247m"; txt = "$e[38;2;192;132;252m"; dim = "$e[38;2;91;33;182m"; err = "$e[1;38;2;251;113;133m" }
    $vt = $false
    try { $vt = $Host.UI.SupportsVirtualTerminal } catch { $vt = $false }
    if ($vt -and -not $env:NO_COLOR) {
        Write-Host ("{0}symbiote{1} {2}{3}{1}" -f $colors.lit, "$e[0m", $colors[$Tone], $Text)
    } else {
        Write-Host "symbiote $Text"
    }
}

function Stop-Symbiote([string]$Text) {
    Write-Symbiote $Text 'err'
    throw "symbiote: $Text"
}

function Invoke-Native([string]$File, [string[]]$Arguments) {
    & $File @Arguments
    if ($LASTEXITCODE -ne 0) { Stop-Symbiote "$File $($Arguments -join ' ') failed with exit code $LASTEXITCODE" }
}

function Get-Download([string]$Url, [string]$OutFile) {
    if (-not $Url.StartsWith('https://')) { Stop-Symbiote "Refusing a non-HTTPS download: $Url" }
    try {
        $ProgressPreference = 'SilentlyContinue'
        Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -MaximumRedirection 10
        return $true
    } catch {
        return $false
    }
}

function Get-Asset {
    $arch = $env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) { $arch = $env:PROCESSOR_ARCHITEW6432 }
    if ($arch -ne 'AMD64') {
        if ($arch -eq 'ARM64') { Write-Symbiote 'no native ARM64 build yet; installing the x86_64 build, which runs under emulation' 'dim' }
        else { Stop-Symbiote "Unsupported CPU $arch" }
    }
    return 'symbiote-windows-x86_64.exe'
}

function Build-FromSource([string]$Repo, [string]$Ref, [string]$Tmp, [string]$OutFile) {
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) { Stop-Symbiote 'git is required to build from source. Install it with: winget install --id Git.Git -e' }
    $cargo = Get-Command cargo -ErrorAction SilentlyContinue
    $cargoPath = if ($cargo) { $cargo.Source } else { Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe' }
    if (-not (Test-Path $cargoPath)) { Stop-Symbiote 'Rust is required to build from source. Install it from https://rustup.rs, then run this again.' }
    $src = Join-Path $Tmp 'src'
    Write-Symbiote "cloning $Repo ($Ref)"
    Invoke-Native git @('clone', '--quiet', '--depth', '1', '--branch', $Ref, "$Repo.git", $src)
    Write-Symbiote 'building with cargo (a few minutes)'
    Invoke-Native $cargoPath @('build', '--release', '--locked', '-p', 'symbioted', '--manifest-path', (Join-Path $src 'rust\Cargo.toml'))
    Copy-Item -Force (Join-Path $src 'rust\target\release\symbiote.exe') $OutFile
}

function Install-Symbiote {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $repo = Get-SymbioteSetting 'SYMBIOTE_REPO' 'https://github.com/wal8y/symbiote'
    $ref = Get-SymbioteSetting 'SYMBIOTE_REF' 'main'
    $version = Get-SymbioteSetting 'SYMBIOTE_VERSION' 'latest'
    $fromSource = (Get-SymbioteSetting 'SYMBIOTE_FROM_SOURCE' '0') -eq '1'
    $binDir = Get-SymbioteSetting 'SYMBIOTE_BIN_DIR' (Join-Path $env:LOCALAPPDATA 'Programs\Symbiote')

    Write-Host ''
    Write-Symbiote 'S Y M B I O T E  living in the host' 'lit'
    Write-Host ''

    if (-not $repo.StartsWith('https://')) { Stop-Symbiote "SYMBIOTE_REPO must be an https:// URL (got $repo)" }
    if ($version -ne 'latest' -and $version -notmatch '^[A-Za-z0-9._-]+$') { Stop-Symbiote "SYMBIOTE_VERSION has unexpected characters: $version" }

    $asset = Get-Asset
    New-Item -ItemType Directory -Force -Path $binDir | Out-Null
    $dest = Join-Path $binDir 'symbiote.exe'
    if ($version -eq 'latest') { $base = "$repo/releases/latest/download" } else { $base = "$repo/releases/download/$version" }
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('symbiote-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    try {
        $binFile = Join-Path $tmp $asset
        $haveRelease = $false
        if (-not $fromSource) {
            Write-Symbiote "downloading $asset ($version)"
            $haveRelease = Get-Download "$base/$asset" $binFile
        }
        if ($haveRelease) {
            $sumFile = "$binFile.sha256"
            if (-not (Get-Download "$base/$asset.sha256" $sumFile)) {
                Stop-Symbiote "The release has $asset but no $asset.sha256, so it cannot be verified. Nothing was installed. Set SYMBIOTE_FROM_SOURCE=1 to build it yourself."
            }
            $expected = ((Get-Content -Raw $sumFile).Trim() -split '\s+')[0].ToLowerInvariant()
            if ($expected -notmatch '^[0-9a-f]{64}$') { Stop-Symbiote "The published checksum for $asset is malformed." }
            $actual = (Get-FileHash -Algorithm SHA256 -Path $binFile).Hash.ToLowerInvariant()
            if ($expected -ne $actual) { Stop-Symbiote "Checksum mismatch for $asset (expected $expected, got $actual). Nothing was installed." }
            Write-Symbiote "checksum verified ($actual)"
        } else {
            if (-not $fromSource) { Write-Symbiote "no prebuilt $asset for $version; building from source instead" 'dim' }
            Build-FromSource $repo $ref $tmp $binFile
        }
        $running = Get-Process -Name 'symbiote' -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $dest }
        if ($running) { Stop-Symbiote "Symbiote is running from $dest. Run 'symbiote stop' first, then install again." }
        Move-Item -Force $binFile $dest
    } finally {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }

    $installed = & $dest version
    if ($LASTEXITCODE -ne 0) { Stop-Symbiote "The installed binary does not run on this system: $dest" }
    Write-Symbiote "installed $installed at $dest"

    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not $userPath) { $userPath = '' }
    if (($userPath -split ';') -notcontains $binDir) {
        [Environment]::SetEnvironmentVariable('Path', (($userPath.TrimEnd(';') + ";$binDir").TrimStart(';')), 'User')
        Write-Symbiote "added $binDir to your user PATH (open a new terminal to use the symbiote command)"
    }
    if (($env:Path -split ';') -notcontains $binDir) { $env:Path = "$env:Path;$binDir" }

    if ((Get-SymbioteSetting 'SYMBIOTE_NO_SETUP' '0') -eq '1') {
        Write-Symbiote 'done. Run: symbiote setup'
        return
    }
    if (-not [Environment]::UserInteractive -or [Console]::IsInputRedirected) {
        Write-Symbiote 'installed. No interactive console is attached, so run the wizard yourself: symbiote setup'
        return
    }
    Write-Symbiote 'starting the setup wizard'
    & $dest setup
}

Install-Symbiote
