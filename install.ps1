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
        Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -MaximumRedirection 10
        return $true
    } catch {
        return $false
    }
}

function Install-Symbiote {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $repo = Get-SymbioteSetting 'SYMBIOTE_REPO' 'https://github.com/wal8y/symbiote'
    $ref = Get-SymbioteSetting 'SYMBIOTE_REF' 'main'
    $version = Get-SymbioteSetting 'SYMBIOTE_VERSION' 'latest'
    $root = Get-SymbioteSetting 'SYMBIOTE_HOME' (Join-Path $env:USERPROFILE '.symbiote')
    $app = Join-Path $root 'app'
    $binDir = Join-Path $root 'bin'
    $cmdDir = Join-Path $root 'cmd'

    Write-Host ''
    Write-Symbiote 'S Y M B I O T E  living in the host' 'lit'
    Write-Host ''

    if (-not $repo.StartsWith('https://')) { Stop-Symbiote "SYMBIOTE_REPO must be an https:// URL (got $repo)" }
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) { Stop-Symbiote 'git is required. Install it with: winget install --id Git.Git -e' }
    $nodeCmd = Get-Command node -ErrorAction SilentlyContinue
    if (-not $nodeCmd) { Stop-Symbiote 'Node.js 20 or newer is required. Install it with: winget install --id OpenJS.NodeJS.LTS -e' }
    $node = $nodeCmd.Source
    & $node -e "process.exit(Number(process.versions.node.split('.')[0]) >= 20 ? 0 : 1)"
    if ($LASTEXITCODE -ne 0) { Stop-Symbiote "Node.js 20 or newer is required (found $(& $node --version))" }
    if (-not (Get-Command npm -ErrorAction SilentlyContinue)) { Stop-Symbiote 'npm is required (it ships with Node.js).' }

    New-Item -ItemType Directory -Force -Path $root, $binDir, $cmdDir | Out-Null

    if (Test-Path (Join-Path $app '.git')) {
        Write-Symbiote "updating $app"
        $dirty = & git -C $app status --porcelain --untracked-files=no
        if ($dirty) { Stop-Symbiote "$app has local changes. Move them away or set SYMBIOTE_HOME to another directory." }
        Invoke-Native git @('-C', $app, 'fetch', '--quiet', '--depth', '1', 'origin', $ref)
        Invoke-Native git @('-C', $app, 'checkout', '--quiet', '--detach', 'FETCH_HEAD')
    } else {
        Write-Symbiote "fetching Symbiote ($ref) into $app"
        Invoke-Native git @('clone', '--quiet', '--depth', '1', '--branch', $ref, "$repo.git", $app)
    }

    Write-Symbiote 'installing console dependencies'
    Push-Location $app
    try { Invoke-Native npm @('ci', '--omit=dev', '--no-audit', '--no-fund', '--loglevel=error') } finally { Pop-Location }

    $asset = 'symbiote-windows-x86_64.exe'
    $dest = Join-Path $binDir 'symbiote.exe'
    if ($version -eq 'latest') { $base = "$repo/releases/latest/download" } else { $base = "$repo/releases/download/$version" }
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("symbiote-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    try {
        Write-Symbiote "looking for a prebuilt core ($asset)"
        $binFile = Join-Path $tmp $asset
        if (Get-Download "$base/$asset" $binFile) {
            $sumFile = "$binFile.sha256"
            if (Get-Download "$base/$asset.sha256" $sumFile) {
                $expected = ((Get-Content -Raw $sumFile).Trim() -split '\s+')[0].ToLowerInvariant()
                if ($expected -notmatch '^[0-9a-f]{64}$') { Stop-Symbiote "The published checksum for $asset is malformed." }
                $actual = (Get-FileHash -Algorithm SHA256 -Path $binFile).Hash.ToLowerInvariant()
                if ($expected -ne $actual) { Stop-Symbiote "Checksum mismatch for $asset (expected $expected, got $actual). Nothing was installed." }
                Write-Symbiote 'checksum verified'
            } else {
                Write-Symbiote 'no .sha256 is published for this release; the download was not checksum-verified' 'dim'
            }
            Move-Item -Force $binFile $dest
        } else {
            $cargo = Get-Command cargo -ErrorAction SilentlyContinue
            $cargoPath = if ($cargo) { $cargo.Source } else { Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe' }
            if (-not (Test-Path $cargoPath)) {
                Stop-Symbiote "There is no prebuilt Symbiote core for Windows yet and Rust is not installed. Install Rust from https://rustup.rs, then run this installer again; it builds the core with: cargo build --release -p symbioted"
            }
            Write-Symbiote 'no prebuilt core; building it with cargo (a few minutes)'
            Invoke-Native $cargoPath @('build', '--release', '--locked', '-p', 'symbioted', '--manifest-path', (Join-Path $app 'rust\Cargo.toml'))
            Copy-Item -Force (Join-Path $app 'rust\target\release\symbiote.exe') $dest
        }
    } finally {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }

    $cli = Join-Path $app 'bin\symbiote.js'
    $shim = Join-Path $cmdDir 'symbiote.cmd'
    $lines = @('@echo off', "set `"SYMBIOTE_HOME=$root`"", "set `"SYMBIOTE_BIN=$dest`"", "`"$node`" `"$cli`" %*")
    Set-Content -Path $shim -Value $lines -Encoding ASCII
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not $userPath) { $userPath = '' }
    if (($userPath -split ';') -notcontains $cmdDir) {
        [Environment]::SetEnvironmentVariable('Path', (($userPath.TrimEnd(';') + ";$cmdDir").TrimStart(';')), 'User')
        Write-Symbiote "added $cmdDir to your user PATH (open a new terminal to use the symbiote command)"
    }
    $env:Path = "$env:Path;$cmdDir"

    if ((Get-SymbioteSetting 'SYMBIOTE_NO_SETUP' '0') -eq '1') {
        Write-Symbiote 'done. Run: symbiote setup'
        return
    }
    $env:SYMBIOTE_HOME = $root
    $env:SYMBIOTE_BIN = $dest
    $setupArgs = @($cli, 'setup')
    if ((Get-SymbioteSetting 'SYMBIOTE_WINDOW' '0') -eq '1') { $setupArgs += '--window' }
    Write-Symbiote 'starting the setup wizard'
    & $node @setupArgs
}

Install-Symbiote
