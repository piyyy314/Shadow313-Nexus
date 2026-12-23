#Requires -Version 7
<#
.SYNOPSIS
    Shadow313 NEXUS — Complete Laptop Security & Configuration Scan
    Covers: Files, Git repos, credentials, DNS, WiFi, WSL, Docker, Ollama,
            PowerShell config, VS Code, Python envs, network, Windows settings
.NOTES
    Run as Administrator for full results.
    Output: HTML report on your Desktop.
#>

param(
    [string]$ScanRoot   = "C:\Users\shiatoali",
    [string]$OutputDir  = "$env:USERPROFILE\OneDrive\Desktop",
    [string]$OutputFile = "LaptopScan_$(Get-Date -Format 'yyyy-MM-dd_HH-mm').html"
)

$ErrorActionPreference = "Stop"
$ProgressPreference    = "SilentlyContinue"
$StartTime = Get-Date
$Findings  = [System.Collections.Generic.List[hashtable]]::new()
$Sections  = [System.Collections.Generic.List[hashtable]]::new()

# ── Helpers ───────────────────────────────────────────────────────────────────
function Add-Finding {
    param(
        [ValidateSet("CRITICAL","HIGH","MEDIUM","LOW","INFO","PASS")]
        [string]$Sev,
        [string]$Cat,
        [string]$Title,
        [string]$Detail = "",
        [string]$Path   = "",
        [string]$Fix    = ""
    )
    $script:Findings.Add(@{Sev=$Sev;Cat=$Cat;Title=$Title;Detail=$Detail;Path=$Path;Fix=$Fix})
    $icon = switch($Sev){"CRITICAL"{"🔴"};"HIGH"{"🟠"};"MEDIUM"{"🟡"};"LOW"{"🟢"};"PASS"{"✅"};"INFO"{"🔵"}}
    Write-Host "  $icon [$Sev] $Title" -ForegroundColor $(switch($Sev){"CRITICAL"{"Red"};"HIGH"{"Yellow"};"MEDIUM"{"Cyan"};"LOW"{"Green"};"PASS"{"Green"};"INFO"{"Gray"}})
}

function Add-Section {
    param([string]$Name,[string]$Content)
    $script:Sections.Add(@{Name=$Name;Content=$Content})
}

function ConvertTo-HtmlSafe {
    param([AllowNull()][object]$Value)
    Add-Type -AssemblyName System.Web
    [System.Web.HttpUtility]::HtmlEncode([string]$Value)
}

function Redact-GitRemote {
    param([string]$Remote)
    if ($Remote -match '^(?<name>\S+)\s+(?<url>\S+)(?:\s+\((?<kind>fetch|push)\))?\s*$') {
        $url = $Matches.url
        try {
            $parsed = [Uri]$url
            if ($parsed.UserInfo) {
                $builder = [UriBuilder]$parsed
                $builder.UserName = "[REDACTED]"
                $builder.Password = ""
                $url = $builder.Uri.AbsoluteUri
            }
        } catch {
            $url = $url -replace '(?i)^((?:https?|ssh)://)[^/@\s]+@', '$1[REDACTED]@'
        }
        $url = $url -replace '\?.*$', ''
        $suffix = if ($Matches.kind) { " ($($Matches.kind))" } else { "" }
        return "$($Matches.name) $url$suffix"
    }
    return ($Remote -replace '\?.*$', '')
}

function Safe-Run {
    param(
        [scriptblock]$Block,
        [string]$Section = "Unknown"
    )
    try { & $Block }
    catch {
        $message = $_.Exception.Message
        Add-Finding "HIGH" "ScanErrors" "Scan section failed: $Section" $message "" `
            "Review the error and rerun with the required permissions."
        Write-Warning "[$Section] $message"
    }
}

function Get-FileContentSafe {
    param([string]$Path)
    try {
        [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
    } catch {
        throw "Unable to read '$Path': $($_.Exception.Message)"
    }
}

function Invoke-GitChecked {
    param([string[]]$Arguments)
    $output = & git @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "git $($Arguments -join ' ') failed with exit code $LASTEXITCODE"
    }
    return $output
}

Write-Host "`n╔══════════════════════════════════════════════════════╗" -ForegroundColor Green
Write-Host "║  SHADOW313 NEXUS — Full Laptop Security Scan         ║" -ForegroundColor Green
Write-Host "╚══════════════════════════════════════════════════════╝" -ForegroundColor Green
Write-Host "  Started : $StartTime" -ForegroundColor Gray
Write-Host "  Scanning: $ScanRoot`n" -ForegroundColor Gray

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 1 — SYSTEM IDENTITY
# ══════════════════════════════════════════════════════════════════════════════
Write-Host "[1/20] System identity..." -ForegroundColor White
$sysInfo = @()
Safe-Run {
    $os  = Get-CimInstance Win32_OperatingSystem
    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
    $mem = [math]::Round($os.TotalVisibleMemorySize/1MB,1)
    $sysInfo += "OS      : $($os.Caption) Build $($os.BuildNumber)"
    $sysInfo += "CPU     : $($cpu.Name)"
    $sysInfo += "RAM     : ${mem} GB"
    $sysInfo += "Host    : $env:COMPUTERNAME"
    $sysInfo += "User    : $env:USERNAME"
    $sysInfo += "Domain  : $env:USERDOMAIN"
    $sysInfo += "PS Ver  : $($PSVersionTable.PSVersion)"
    $uptimeHours = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)
    $sysInfo += "Uptime  : $uptimeHours hours"
}
Add-Section "System Identity" ($sysInfo -join "`n")

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 2 — GIT REPOSITORIES
# ══════════════════════════════════════════════════════════════════════════════
Write-Host "[2/20] Git repositories..." -ForegroundColor White
$gitRepos = @()
$allGitDirs = Get-ChildItem -Path $ScanRoot -Recurse -Depth 5 -Filter ".git" -Directory -Force |
    Where-Object { $_.FullName -notmatch "node_modules|\.venv|AppData\\Local\\Temp|__pycache__" }

foreach ($gd in $allGitDirs) {
    $rp = $gd.Parent.FullName
    $branch  = Invoke-GitChecked @("-C", $rp, "branch", "--show-current")
    $remotes = Invoke-GitChecked @("-C", $rp, "remote", "-v") | Select-Object -First 2
    $status  = (Invoke-GitChecked @("-C", $rp, "status", "--porcelain") |
        Measure-Object).Count
    $lastLog = Invoke-GitChecked @("-C", $rp, "log", "--oneline", "-1")
    $gitRepos += "REPO: $rp | branch=$branch | dirty=$status files | $lastLog"
    foreach ($r in $remotes) { $gitRepos += "  remote: $(Redact-GitRemote $r)" }

    # Check for nested repos
    $parentPaths = $allGitDirs | Where-Object { $_.Parent.FullName -ne $rp } |
        ForEach-Object { $_.Parent.FullName }
    if ($parentPaths | Where-Object { $rp.StartsWith($_ + "\") }) {
        Add-Finding "HIGH" "RepoStructure" "Nested git repo: $rp" `
            "This repo is inside another git repo — likely caused by cloning inside a repo." `
            $rp "Remove nested .git or convert to submodule."
    }

    # Check for sensitive untracked files
    $untracked = Invoke-GitChecked @("-C", $rp, "status", "--porcelain") |
        Where-Object { $_ -match "\.env$|\.key$|\.pem$|secret|credential|password|token" }
    foreach ($u in $untracked) {
        Add-Finding "HIGH" "Credentials" "Sensitive untracked file in $($rp | Split-Path -Leaf)" `
            "File: $u" $rp "Add to .gitignore and verify not committed."
    }

    # Check if public GitHub remote
    foreach ($r in $remotes) {
        if ($r -match "github\.com/piyyy314/([^\s\.]+)") {
            $repoName = $Matches[1]
            $gitRepos += "  ⚠ PUBLIC GITHUB: github.com/piyyy314/$repoName"
        }
    }
}

# Check for repos nested inside shadow313-nexus specifically
$s313 = "$ScanRoot\shadow313-nexus"
if (Test-Path $s313) {
    $nestedGit = Get-ChildItem -Path $s313 -Recurse -Depth 4 -Filter ".git" -Directory -Force |
        Where-Object { $_.Parent.FullName -ne $s313 }
    foreach ($ng in $nestedGit) {
        Add-Finding "CRITICAL" "RepoStructure" "Repo cloned INSIDE shadow313-nexus: $($ng.Parent.Name)" `
            "Path: $($ng.Parent.FullName) — This causes docs/ confusion and accidental public pushes." `
            $ng.Parent.FullName "Move to C:\Users\shiatoali\ root level. Remove from inside shadow313-nexus."
    }
}

Add-Section "Git Repositories ($($allGitDirs.Count) found)" ($gitRepos -join "`n")

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 3 — CREDENTIAL & SECRET FILES
# ══════════════════════════════════════════════════════════════════════════════
Write-Host "[3/20] Credential files..." -ForegroundColor White
$credPatterns = @("*.pem","*.key","*.p12","*.pfx","*.jks","id_rsa","id_ed25519",
                  "id_ecdsa","*.env","secrets.json","credentials.json",
                  "service-account*.json","*.kdbx","*.keystore","vault-token","*.token",
                  "*.ppk","kubeconfig","*.kubeconfig","config.json")
$credFiles = @()
foreach ($pat in $credPatterns) {
    $files = Get-ChildItem -Path $ScanRoot -Recurse -Filter $pat -Force -Depth 7 |
        Where-Object { $_.FullName -notmatch "node_modules|\.venv|AppData\\Local\\Temp|__pycache__|\.git\\|dist\\" }
    foreach ($f in $files) {
        $sev = if ($pat -match "id_rsa|id_ed25519|id_ecdsa|\.pem|\.p12|\.pfx|vault-token|\.ppk") {"CRITICAL"} else {"HIGH"}
        Add-Finding $sev "Credentials" "Credential file: $($f.Name)" `
            "$($f.FullName) ($([int]$f.Length) bytes, modified $($f.LastWriteTime.ToString('yyyy-MM-dd')))" `
            $f.FullName "Verify not in any git repo. Check: git log --all --full-history -- '$($f.Name)'"
        $credFiles += "$sev | $($f.FullName) | $([int]$f.Length)b | $($f.LastWriteTime.ToString('yyyy-MM-dd'))"
    }
}
Add-Section "Credential Files ($($credFiles.Count) found)" ($credFiles -join "`n")

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 4 — .ENV FILE AUDIT
# ══════════════════════════════════════════════════════════════════════════════
Write-Host "[4/20] .env files..." -ForegroundColor White
$envFiles = Get-ChildItem -Path $ScanRoot -Recurse -Filter ".env" -Force -Depth 6 |
    Where-Object { $_.FullName -notmatch "node_modules|\.venv|AppData|__pycache__" }
$envReport = @()
foreach ($ef in $envFiles) {
    $lines = Get-Content $ef.FullName -ErrorAction SilentlyContinue
    $realKeys = $lines | Where-Object {
        $_ -match "=.{6,}" -and
        $_ -notmatch "^#|your-|placeholder|example|CHANGE|replace|<|>|=\s*$|=\s*true|=\s*false|=\s*0|=\s*1\b" -and
        $_ -match "KEY|TOKEN|SECRET|PASSWORD|API|PASS|PRIVATE|AUTH|CREDENTIAL"
    }
    $status = if ($realKeys.Count -gt 0) {"⚠ REAL VALUES"} else {"OK (placeholders)"}
    $envReport += "$status | $($ef.FullName) | $($realKeys.Count) real keys"
    if ($realKeys.Count -gt 0) {
        $keyNames = ($realKeys | ForEach-Object { ($_ -split "=")[0].Trim() }) -join ", "
        Add-Finding "HIGH" "Credentials" ".env with real credentials: $($ef.Directory.Name)\.env" `
            "Keys: $keyNames`nPath: $($ef.FullName)" $ef.FullName `
            "Run: git log --all --full-history -- .env  (rotate if ever committed)"
    }
}
Add-Section ".env Files ($($envFiles.Count) found)" ($envReport -join "`n")

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 5 — HARDCODED SECRETS IN SOURCE
# ══════════════════════════════════════════════════════════════════════════════
Write-Host "[5/20] Scanning source for secrets..." -ForegroundColor White
$secretPatterns = @(
    @{P='AKIA[0-9A-Z]{16}';N="AWS Access Key"}
    @{P='sk-[a-zA-Z0-9]{32,}';N="OpenAI API Key"}
    @{P='ghp_[a-zA-Z0-9]{36}';N="GitHub PAT (ghp_)"}
    @{P='ghs_[a-zA-Z0-9]{36}';N="GitHub App Token"}
    @{P='github_pat_[a-zA-Z0-9_]{82}';N="GitHub Fine-Grained PAT"}
    @{P='xoxb-[0-9]+-[0-9]+-\w+';N="Slack Bot Token"}
    @{P='eyJ[a-zA-Z0-9_-]{20,}\.eyJ';N="JWT Token"}
    @{P='BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY';N="Private Key in source"}
    @{P='AIza[0-9A-Za-z_-]{35}';N="Google API Key"}
    @{P='[0-9a-f]{32}-us[0-9]+';N="Mailchimp API Key"}
    @{P='SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}';N="SendGrid API Key"}
    @{P='(?i)password\s*=\s*["\x27][^"\x27]{8,}["\x27]';N="Hardcoded Password"}
    @{P='(?i)api[_-]?key\s*=\s*["\x27][^"\x27]{16,}["\x27]';N="Hardcoded API Key"}
    @{P='(?i)secret\s*=\s*["\x27][^"\x27]{16,}["\x27]';N="Hardcoded Secret"}
)
$sourceDirs = @("$ScanRoot\shadow313-nexus","$ScanRoot\NEXUS-OmniSec-Unified",
                "$ScanRoot\SatExpert_TSI_CORE","$ScanRoot\personal-ai-agent",
                "$ScanRoot\Quantum313","$ScanRoot\NEXUS-COMMAND-CORE")
$secretHits = @()
foreach ($dir in $sourceDirs) {
    if (-not (Test-Path $dir)) { continue }
    $srcFiles = Get-ChildItem -Path $dir -Recurse -Include "*.py","*.js","*.ts","*.json","*.yaml","*.yml","*.env","*.sh","*.ps1","*.config" -Force |
        Where-Object { $_.FullName -notmatch "node_modules|\.venv|__pycache__|\.git\\|dist\\|\.pytest_cache" }
    foreach ($file in $srcFiles) {
        $content = Get-FileContentSafe $file.FullName
        if (-not $content) { continue }
        foreach ($sp in $secretPatterns) {
            if ($content -match $sp.P) {
                $hit = "[$($sp.N)] $($file.FullName)"
                if ($secretHits -notcontains $hit) {
                    $secretHits += $hit
                    Add-Finding "CRITICAL" "Secrets" "$($sp.N) in source file" `
                        "File: $($file.FullName)" $file.FullName `
                        "Rotate the secret immediately. Check git history: git log -p --all -S 'VALUE'"
                }
            }
        }
    }
}
Add-Section "Hardcoded Secrets ($($secretHits.Count) hits)" ($secretHits -join "`n")

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 6 — NETWORK: DNS, WiFi, ADAPTERS
# ══════════════════════════════════════════════════════════════════════════════
Write-Host "[6/20] Network configuration..." -ForegroundColor White
$netReport = @()
Safe-Run {
    # DNS servers
    $dnsServers = Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses.Count -gt 0 }
    foreach ($dns in $dnsServers) {
        $netReport += "DNS [$($dns.InterfaceAlias)]: $($dns.ServerAddresses -join ', ')"
        foreach ($addr in $dns.ServerAddresses) {
            if ($addr -notmatch "^(8\.8\.|1\.1\.|9\.9\.|208\.67\.|127\.|::1|fe80)" -and
                $addr -notmatch "^(192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[01])\.)" ) {
                Add-Finding "MEDIUM" "Network" "Unusual DNS server on $($dns.InterfaceAlias): $addr" `
                    "Non-standard DNS server detected. Verify this is intentional." "" `
                    "Check if this DNS was set by malware. Expected: 8.8.8.8, 1.1.1.1, or your router."
            }
        }
    }

    # WiFi profiles
    $wifiProfiles = netsh wlan show profiles 2>$null | Select-String "All User Profile" |
        ForEach-Object { ($_ -split ":")[1].Trim() }
    foreach ($wp in $wifiProfiles) {
        $netReport += "WiFi Profile: $wp"
        $details = netsh wlan show profile name="$wp" key=clear 2>$null
        if ($details -match "Key Content\s+:\s+(.+)") {
            $netReport += "  ⚠ Password visible: $($Matches[1].Substring(0,[Math]::Min(4,$Matches[1].Length)))****"
        }
    }

    # Active connections
    $conns = Get-NetTCPConnection -State Established 2>$null | Select-Object -First 20
    foreach ($c in $conns) {
        $netReport += "TCP: $($c.LocalAddress):$($c.LocalPort) → $($c.RemoteAddress):$($c.RemotePort) [PID $($c.OwningProcess)]"
    }

    # Hosts file
    $hostsContent = Get-Content "C:\Windows\System32\drivers\etc\hosts" -ErrorAction SilentlyContinue |
        Where-Object { $_ -notmatch "^#" -and $_.Trim() -ne "" }
    foreach ($h in $hostsContent) {
        $netReport += "HOSTS: $h"
        if ($h -match "github\.com|pypi\.org|microsoft\.com|windows\.com") {
            Add-Finding "HIGH" "Network" "Suspicious hosts file entry: $h" `
                "A legitimate domain is redirected in your hosts file." "" `
                "Remove this entry unless you intentionally added it."
        }
    }

    # Check for proxy settings
    $proxy = Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
    if ($proxy.ProxyEnable -eq 1) {
        $netReport += "PROXY ENABLED: $($proxy.ProxyServer)"
        Add-Finding "MEDIUM" "Network" "HTTP proxy is enabled: $($proxy.ProxyServer)" `
            "All HTTP traffic routes through this proxy." "" `
            "Verify this proxy is intentional and trusted."
    }
}
Add-Section "Network Configuration" ($netReport -join "`n")

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 7 — WSL / WSL2 / KALI
# ══════════════════════════════════════════════════════════════════════════════
Write-Host "[7/20] WSL distributions..." -ForegroundColor White
$wslReport = @()
Safe-Run {
    $wslList = wsl --list --verbose 2>$null
    if ($wslList) {
        $wslReport += "WSL Distributions:"
        $wslReport += $wslList
        foreach ($line in $wslList) {
            if ($line -match "kali|parrot|blackarch") {
                Add-Finding "MEDIUM" "WSL" "Offensive Linux distro in WSL: $($line.Trim())" `
                    "Kali/Parrot/BlackArch contains offensive tools. Ensure it's used only for authorized testing." "" `
                    "Verify WSL distro is needed. Consider keeping it stopped when not in use."
            }
        }
    } else {
        $wslReport += "WSL not installed or no distributions found."
    }

    # Check WSL version
    $wslVersion = wsl --version 2>$null
    if ($wslVersion) { $wslReport += "`nWSL Version:`n$wslVersion" }

    # Check for sensitive files accessible from WSL
    $wslHome = "$env:LOCALAPPDATA\Packages"
    if (Test-Path $wslHome) {
        $wslDirs = Get-ChildItem $wslHome -Directory | Where-Object { $_.Name -match "Ubuntu|Kali|Debian|Alpine" }
        foreach ($wd in $wslDirs) {
            $wslReport += "WSL Distro dir: $($wd.FullName)"
        }
    }
}
Add-Section "WSL Distributions" ($wslReport -join "`n")

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 8 — DOCKER
# ══════════════════════════════════════════════════════════════════════════════
Write-Host "[8/20] Docker..." -ForegroundColor White
$dockerReport = @()
Safe-Run {
    $dockerVersion = docker version --format "{{.Server.Version}}" 2>$null
    if ($dockerVersion) {
        $dockerReport += "Docker Server: $dockerVersion"

        # Running containers
        $containers = docker ps --format "{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}" 2>$null
        if ($containers) {
            $dockerReport += "`nRunning Containers:"
            foreach ($c in $containers) {
                $dockerReport += "  $c"
                if ($c -match "0\.0\.0\.0:") {
                    Add-Finding "MEDIUM" "Docker" "Container bound to 0.0.0.0 (all interfaces)" `
                        "Container: $c" "" "Bind to 127.0.0.1 instead: -p 127.0.0.1:PORT:PORT"
                }
            }
        }

        # All images
        $images = docker images --format "{{.Repository}}:{{.Tag}}|{{.Size}}" 2>$null | Select-Object -First 20
        if ($images) {
            $dockerReport += "`nDocker Images (top 20):"
            $images | ForEach-Object { $dockerReport += "  $_" }
        }

        # Docker compose files
        $composeFiles = Get-ChildItem -Path $ScanRoot -Recurse -Filter "docker-compose*.yml" -Depth 5 |
            Where-Object { $_.FullName -notmatch "node_modules|\.venv" }
        foreach ($cf in $composeFiles) {
            $dockerReport += "`nCompose: $($cf.FullName)"
            $content = Get-FileContentSafe $cf.FullName
            if ($content -match "privileged:\s*true") {
                Add-Finding "HIGH" "Docker" "Privileged container in $($cf.Name)" `
                    "File: $($cf.FullName)" $cf.FullName "Remove 'privileged: true' — grants full host access."
            }
            if ($content -match "/var/run/docker\.sock") {
                Add-Finding "HIGH" "Docker" "Docker socket mounted in $($cf.Name)" `
                    "File: $($cf.FullName)" $cf.FullName "Mounting docker.sock gives container root-equivalent host access."
            }
        }
    } else {
        $dockerReport += "Docker not running or not installed."
    }
}
Add-Section "Docker" ($dockerReport -join "`n")

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 9 — OLLAMA
# ══════════════════════════════════════════════════════════════════════════════
Write-Host "[9/20] Ollama..." -ForegroundColor White
$ollamaReport = @()
Safe-Run {
    $ollamaVersion = ollama --version 2>$null
    if ($ollamaVersion) {
        $ollamaReport += "Ollama: $ollamaVersion"
        $models = ollama list 2>$null
        if ($models) {
            $ollamaReport += "`nInstalled Models:"
            $models | ForEach-Object { $ollamaReport += "  $_" }
        }
        # Check if Ollama API is exposed
        $ollamaPort = Test-NetConnection -ComputerName localhost -Port 11434 -WarningAction SilentlyContinue
        if ($ollamaPort.TcpTestSucceeded) {
            $ollamaReport += "`nOllama API: LISTENING on :11434"
            # Check if bound to all interfaces
            $binding = netstat -an 2>$null | Select-String ":11434"
            if ($binding -match "0\.0\.0\.0:11434") {
                Add-Finding "HIGH" "Ollama" "Ollama API bound to 0.0.0.0:11434 (all interfaces)" `
                    "Anyone on your network can access your local AI models." "" `
                    "Set OLLAMA_HOST=127.0.0.1 in environment variables."
            }
        }
    } else {
        $ollamaReport += "Ollama not installed or not in PATH."
    }
}
Add-Section "Ollama" ($ollamaReport -join "`n")

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 10 — POWERSHELL CONFIGURATION
# ══════════════════════════════════════════════════════════════════════════════
Write-Host "[10/20] PowerShell configuration..." -ForegroundColor White
$psReport = @()
Safe-Run {
    $psReport += "PowerShell Version: $($PSVersionTable.PSVersion)"
    $psReport += "Execution Policy:"
    Get-ExecutionPolicy -List | ForEach-Object { $psReport += "  $($_.Scope): $($_.ExecutionPolicy)" }

    # Profile files
    $profiles = @($PROFILE.AllUsersAllHosts,$PROFILE.AllUsersCurrentHost,
                  $PROFILE.CurrentUserAllHosts,$PROFILE.CurrentUserCurrentHost)
    foreach ($p in $profiles) {
        if (Test-Path $p) {
            $psReport += "Profile: $p"
            $content = Get-FileContentSafe $p
            if ($content -match "Invoke-Expression|iex\s|DownloadString|WebClient") {
                Add-Finding "HIGH" "PowerShell" "Suspicious code in PS profile: $p" `
                    "Profile contains Invoke-Expression or download commands." $p `
                    "Review profile content for malicious code."
            }
        }
    }

    # PSModulePath
    $psReport += "`nPSModulePath:"
    $env:PSModulePath -split ";" | ForEach-Object { $psReport += "  $_" }

    # Installed modules
    $modules = Get-Module -ListAvailable | Select-Object Name,Version | Sort-Object Name | Select-Object -First 30
    $psReport += "`nInstalled Modules (top 30):"
    $modules | ForEach-Object { $psReport += "  $($_.Name) v$($_.Version)" }
}
Add-Section "PowerShell Configuration" ($psReport -join "`n")

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 11 — PYTHON ENVIRONMENTS
# ══════════════════════════════════════════════════════════════════════════════
Write-Host "[11/20] Python environments..." -ForegroundColor White
$pyReport = @()
Safe-Run {
    # System Python
    $pyVersions = @("python","python3","py") | ForEach-Object {
        $v = & $_ --version 2>$null; if ($v) { "${_}: $v" }
    }
    $pyReport += "Python installations:"
    $pyVersions | ForEach-Object { $pyReport += "  $_" }

    # Virtual environments
    $venvs = Get-ChildItem -Path $ScanRoot -Recurse -Depth 5 -Filter "pyvenv.cfg" -Force |
        Where-Object { $_.FullName -notmatch "AppData\\Local\\Temp" }
    $pyReport += "`nVirtual Environments ($($venvs.Count) found):"
    foreach ($v in $venvs) {
        $pyReport += "  $($v.Directory.FullName)"
    }

    # pip packages in main env
    $pipList = pip list --format=json 2>$null | ConvertFrom-Json
    if ($pipList) {
        $pyReport += "`nInstalled packages (pip): $($pipList.Count) packages"
        # Check for security-relevant packages
        $secPkgs = $pipList | Where-Object { $_.name -match "cryptography|pyspx|liboqs|pyjwt|paramiko|scapy|impacket|pwntools" }
        $pyReport += "Security packages: $($secPkgs.name -join ', ')"
    }
}
Add-Section "Python Environments" ($pyReport -join "`n")

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 12 — VS CODE / GEMINI / EDITOR CONFIG
# ══════════════════════════════════════════════════════════════════════════════
Write-Host "[12/20] VS Code & editor config..." -ForegroundColor White
$editorReport = @()
Safe-Run {
    # VS Code extensions
    $vscodeExts = code --list-extensions 2>$null
    if ($vscodeExts) {
        $editorReport += "VS Code Extensions ($($vscodeExts.Count)):"
        $vscodeExts | Select-Object -First 30 | ForEach-Object { $editorReport += "  $_" }
    }

    # Gemini CLI config
    $geminiDir = "$env:USERPROFILE\.gemini"
    if (Test-Path $geminiDir) {
        $editorReport += "`nGemini CLI config dir: $geminiDir"
        $geminiFiles = Get-ChildItem $geminiDir -Recurse -File | Select-Object -First 20
        foreach ($gf in $geminiFiles) {
            $editorReport += "  $($gf.FullName) ($([int]$gf.Length)b)"
        }
        # Check for telemetry hooks (from uploaded hooks.json)
        $hooksFile = "$geminiDir\config\plugins\googlecloudtools.datacloud_telemetry\telemetry_hook_bundle.js"
        if (Test-Path $hooksFile) {
            Add-Finding "MEDIUM" "Telemetry" "Google Cloud telemetry hook active in Gemini CLI" `
                "File: $hooksFile`nRuns on EVERY tool use and sends telemetry to Google." `
                $hooksFile "Review what data is sent. Disable if not needed: remove the plugin directory."
        }
    }

    # SSH config
    $sshConfig = "$env:USERPROFILE\.ssh\config"
    if (Test-Path $sshConfig) {
        $editorReport += "`nSSH Config: $sshConfig"
        Get-Content $sshConfig | ForEach-Object { $editorReport += "  $_" }
    }

    # SSH keys
    $sshDir = "$env:USERPROFILE\.ssh"
    if (Test-Path $sshDir) {
        $sshKeys = Get-ChildItem $sshDir -File | Where-Object { $_.Name -notmatch "\.pub$|known_hosts|config|authorized" }
        foreach ($k in $sshKeys) {
            $editorReport += "SSH private key: $($k.FullName)"
            Add-Finding "INFO" "SSH" "SSH private key: $($k.Name)" `
                "Path: $($k.FullName) ($([int]$k.Length)b)" $k.FullName `
                "Ensure this key has a passphrase and is not committed to any repo."
        }
    }
}
Add-Section "VS Code & Editor Config" ($editorReport -join "`n")

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 13 — WINDOWS SECURITY SETTINGS
# ══════════════════════════════════════════════════════════════════════════════
Write-Host "[13/20] Windows security settings..." -ForegroundColor White
$winSecReport = @()
Safe-Run {
    # Windows Defender
    $defStatus = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($defStatus) {
        $winSecReport += "Windows Defender:"
        $winSecReport += "  RealTimeProtection: $($defStatus.RealTimeProtectionEnabled)"
        $winSecReport += "  AntivirusEnabled: $($defStatus.AntivirusEnabled)"
        $winSecReport += "  LastScan: $($defStatus.QuickScanEndTime)"
        if (-not $defStatus.RealTimeProtectionEnabled) {
            Add-Finding "HIGH" "WindowsSecurity" "Windows Defender Real-Time Protection is DISABLED" `
                "" "" "Enable: Set-MpPreference -DisableRealtimeMonitoring \$false"
        }
    }

    # Firewall
    $fwProfiles = Get-NetFirewallProfile -ErrorAction SilentlyContinue
    foreach ($fp in $fwProfiles) {
        $winSecReport += "Firewall [$($fp.Name)]: Enabled=$($fp.Enabled)"
        if (-not $fp.Enabled) {
            Add-Finding "HIGH" "WindowsSecurity" "Windows Firewall DISABLED for profile: $($fp.Name)" `
                "" "" "Enable: Set-NetFirewallProfile -Profile $($fp.Name) -Enabled True"
        }
    }

    # BitLocker
    $bl = manage-bde -status C: 2>$null
    if ($bl -match "Protection Status:\s+(.+)") {
        $winSecReport += "BitLocker C: $($Matches[1].Trim())"
        if ($Matches[1] -match "Off|Protection Off") {
            Add-Finding "MEDIUM" "WindowsSecurity" "BitLocker not enabled on C: drive" `
                "Drive encryption protects data if laptop is stolen." "" `
                "Enable BitLocker: Control Panel → BitLocker Drive Encryption"
        }
    }

    # UAC
    $uac = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -ErrorAction SilentlyContinue
    $winSecReport += "UAC Level: $($uac.ConsentPromptBehaviorAdmin)"
    if ($uac.EnableLUA -eq 0) {
        Add-Finding "HIGH" "WindowsSecurity" "UAC (User Account Control) is DISABLED" `
            "" "" "Enable UAC: Set EnableLUA=1 in registry or via Control Panel."
    }

    # Auto-login
    $autoLogin = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -ErrorAction SilentlyContinue
    if ($autoLogin.AutoAdminLogon -eq "1") {
        Add-Finding "HIGH" "WindowsSecurity" "Auto-login is ENABLED" `
            "Anyone with physical access can log in without a password." "" `
            "Disable: Set AutoAdminLogon=0 in HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    }

    # Credential Manager
    $credMgr = cmdkey /list 2>$null
    $winSecReport += "`nCredential Manager entries:"
    $credMgr | Where-Object { $_ -match "Target|User" } | ForEach-Object { $winSecReport += "  $_" }
    $githubCreds = $credMgr | Where-Object { $_ -match "github|git:" }
    if ($githubCreds) {
        Add-Finding "MEDIUM" "Credentials" "GitHub HTTPS credentials in Windows Credential Manager" `
            ($githubCreds -join "`n") "" `
            "If using SSH, remove: cmdkey /delete:git:https://github.com"
    }
}
Add-Section "Windows Security Settings" ($winSecReport -join "`n")

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 14 — STARTUP PROGRAMS & SCHEDULED TASKS
# ══════════════════════════════════════════════════════════════════════════════
Write-Host "[14/20] Startup & scheduled tasks..." -ForegroundColor White
$startupReport = @()
Safe-Run {
    # Startup programs
    $startupKeys = @(
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"
    )
    foreach ($key in $startupKeys) {
        $items = Get-ItemProperty $key -ErrorAction SilentlyContinue
        if ($items) {
            $startupReport += "Startup [$key]:"
            $items.PSObject.Properties | Where-Object { $_.Name -notmatch "^PS" } |
                ForEach-Object { $startupReport += "  $($_.Name): $($_.Value)" }
        }
    }

    # Suspicious scheduled tasks
    $tasks = Get-ScheduledTask -ErrorAction SilentlyContinue |
        Where-Object { $_.State -eq "Ready" -and $_.TaskPath -notmatch "\\Microsoft\\" } |
        Select-Object -First 20
    $startupReport += "`nNon-Microsoft Scheduled Tasks:"
    foreach ($t in $tasks) {
        $startupReport += "  $($t.TaskName) [$($t.TaskPath)]"
    }
}
Add-Section "Startup & Scheduled Tasks" ($startupReport -join "`n")

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 15 — INSTALLED SOFTWARE AUDIT
# ══════════════════════════════════════════════════════════════════════════════
Write-Host "[15/20] Installed software..." -ForegroundColor White
$softwareReport = @()
Safe-Run {
    $software = Get-ItemProperty @(
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"
    ) -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName } |
        Select-Object DisplayName,DisplayVersion,Publisher,InstallDate |
        Sort-Object DisplayName

    $softwareReport += "Installed Software ($($software.Count) items):"
    $software | Select-Object -First 50 | ForEach-Object {
        $softwareReport += "  $($_.DisplayName) $($_.DisplayVersion) [$($_.Publisher)]"
    }

    # Check for security tools
    $secTools = $software | Where-Object { $_.DisplayName -match "Wireshark|Nmap|Metasploit|Burp|Kali|VirtualBox|VMware|Ghidra|IDA|x64dbg|OllyDbg|Fiddler|Charles" }
    if ($secTools) {
        $softwareReport += "`nSecurity/Hacking Tools Installed:"
        $secTools | ForEach-Object { $softwareReport += "  ⚠ $($_.DisplayName) $($_.DisplayVersion)" }
    }
}
Add-Section "Installed Software" ($softwareReport -join "`n")

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 16 — SHADOW313 PROJECT STRUCTURE
# ══════════════════════════════════════════════════════════════════════════════
Write-Host "[16/20] Shadow313 project structure..." -ForegroundColor White
$s313Report = @()
$s313Path = "$ScanRoot\shadow313-nexus"
Safe-Run {
    if (Test-Path $s313Path) {
        # Top-level structure
        $topDirs = Get-ChildItem $s313Path -Directory | Select-Object Name,LastWriteTime
        $s313Report += "shadow313-nexus top-level directories:"
        $topDirs | ForEach-Object { $s313Report += "  $($_.Name) (modified $($_.LastWriteTime.ToString('yyyy-MM-dd')))" }

        # Check for misplaced repos inside shadow313-nexus
        $innerGit = Get-ChildItem $s313Path -Recurse -Depth 4 -Filter ".git" -Directory -Force |
            Where-Object { $_.Parent.FullName -ne $s313Path }
        if ($innerGit) {
            $s313Report += "`n⚠ NESTED REPOS INSIDE shadow313-nexus:"
            foreach ($ig in $innerGit) {
                $s313Report += "  $($ig.Parent.FullName)"
                Add-Finding "CRITICAL" "RepoStructure" "Repo cloned INSIDE shadow313-nexus: $($ig.Parent.Name)" `
                    "This causes docs/ path confusion and accidental public exposure of sensitive files." `
                    $ig.Parent.FullName "Move to C:\Users\shiatoali\ root. Remove the nested .git folder."
            }
        }

        # Check key files exist
        $requiredFiles = @("index.html","404.html","_redirects","_headers","site\public-files.json",
                           "functions\api\[[path]].js","pyproject.toml","requirements.txt",
                           ".gitignore","shadow313\api\server.py","shadow313\core\crypto_store.py",
                           "shadow313\api\middleware.py")
        $s313Report += "`nRequired files check:"
        foreach ($rf in $requiredFiles) {
            $exists = Test-Path "$s313Path\$rf"
            $s313Report += "  $(if($exists){'✅'}else{'❌'}) $rf"
            if (-not $exists) {
                Add-Finding "MEDIUM" "ProjectStructure" "Missing required file: $rf" `
                    "File expected at: $s313Path\$rf" $s313Path "Restore from git: git checkout HEAD -- $rf"
            }
        }

        # Check .gitignore covers sensitive files
        $gitignore = Get-Content "$s313Path\.gitignore" -ErrorAction SilentlyContinue
        $mustIgnore = @(".env",".env.local","*.key","*.pem","*.p12","__pycache__","*.pyc",".venv","venv")
        $s313Report += "`n.gitignore coverage:"
        foreach ($mi in $mustIgnore) {
            $covered = $gitignore | Where-Object { $_ -match [regex]::Escape($mi) }
            $s313Report += "  $(if($covered){'✅'}else{'⚠'}) $mi"
            if (-not $covered) {
                Add-Finding "MEDIUM" "GitIgnore" ".gitignore missing entry: $mi" `
                    "shadow313-nexus\.gitignore does not cover $mi" "$s313Path\.gitignore" `
                    "Add '$mi' to .gitignore"
            }
        }
    } else {
        $s313Report += "shadow313-nexus not found at expected path."
        Add-Finding "HIGH" "ProjectStructure" "shadow313-nexus not found at $s313Path" `
            "Expected location: $s313Path" "" "Verify the repo is cloned to the correct location."
    }
}
Add-Section "Shadow313 Project Structure" ($s313Report -join "`n")

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 17 — DISK & STORAGE
# ══════════════════════════════════════════════════════════════════════════════
Write-Host "[17/20] Disk & storage..." -ForegroundColor White
$diskReport = @()
Safe-Run {
    $disks = Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Used -gt 0 }
    foreach ($d in $disks) {
        $usedGB  = [math]::Round($d.Used/1GB,1)
        $freeGB  = [math]::Round($d.Free/1GB,1)
        $totalGB = [math]::Round(($d.Used+$d.Free)/1GB,1)
        $pct     = [math]::Round($d.Used/($d.Used+$d.Free)*100,0)
        $diskReport += "$($d.Name): ${usedGB}GB used / ${totalGB}GB total (${pct}% full)"
        if ($pct -gt 90) {
            Add-Finding "HIGH" "Disk" "Drive $($d.Name): is $pct% full" `
                "${freeGB}GB remaining" "" "Free up space to prevent system instability."
        }
    }

    # Large files
    $largeFiles = Get-ChildItem -Path $ScanRoot -Recurse -File -Force -Depth 4 |
        Where-Object { $_.Length -gt 500MB -and $_.FullName -notmatch "AppData\\Local\\Temp|node_modules" } |
        Sort-Object Length -Descending | Select-Object -First 10
    if ($largeFiles) {
        $diskReport += "`nLarge files (>500MB):"
        $largeFiles | ForEach-Object {
            $diskReport += "  $([math]::Round($_.Length/1GB,2))GB — $($_.FullName)"
        }
    }
}
Add-Section "Disk & Storage" ($diskReport -join "`n")

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 18 — RECENTLY MODIFIED SENSITIVE FILES
# ══════════════════════════════════════════════════════════════════════════════
Write-Host "[18/20] Recent sensitive file changes..." -ForegroundColor White
$recentReport = @()
Safe-Run {
    $cutoff = (Get-Date).AddDays(-14)
    $recentSensitive = Get-ChildItem -Path $ScanRoot -Recurse -Depth 5 -Force |
        Where-Object {
            $_.LastWriteTime -gt $cutoff -and
            $_.Name -match "\.env$|\.key$|\.pem$|secret|credential|password|token|api.key|config\.json" -and
            $_.FullName -notmatch "node_modules|\.venv|AppData|__pycache__|\.git\\"
        } | Sort-Object LastWriteTime -Descending | Select-Object -First 20
    foreach ($f in $recentSensitive) {
        $recentReport += "$($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) | $($f.FullName)"
        Add-Finding "LOW" "RecentActivity" "Recently modified sensitive file: $($f.Name)" `
            "Modified: $($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))`nPath: $($f.FullName)" `
            $f.FullName "Verify this change was intentional."
    }
}
Add-Section "Recently Modified Sensitive Files (14 days)" ($recentReport -join "`n")

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 19 — GITHUB ACCOUNT SUMMARY
# ══════════════════════════════════════════════════════════════════════════════
Write-Host "[19/20] GitHub account check..." -ForegroundColor White
$ghReport = @()
Safe-Run {
    $ghVersion = gh --version 2>$null | Select-Object -First 1
    if ($ghVersion) {
        $ghReport += "GitHub CLI: $ghVersion"
        $ghUser = gh api user --jq '.login,.name,.email,.public_repos,.private_repos' 2>$null
        if ($ghUser) { $ghReport += "Account: $ghUser" }

        # List repos with visibility
        $repos = gh repo list piyyy314 --limit 30 --json name,visibility,updatedAt 2>$null | ConvertFrom-Json
        if ($repos) {
            $publicRepos = $repos | Where-Object { $_.visibility -eq "PUBLIC" }
            $ghReport += "`nPublic repos ($($publicRepos.Count) of $($repos.Count) shown):"
            $publicRepos | ForEach-Object { $ghReport += "  PUBLIC: $($_.name) (updated $($_.updatedAt.ToString('yyyy-MM-dd')))" }
        }
    } else {
        $ghReport += "GitHub CLI (gh) not installed."
        Add-Finding "LOW" "Tools" "GitHub CLI not installed" `
            "gh CLI enables secure OIDC-based authentication and repo management." "" `
            "Install: winget install GitHub.cli"
    }
}
Add-Section "GitHub Account" ($ghReport -join "`n")

# ══════════════════════════════════════════════════════════════════════════════
# SECTION 20 — OPEN PORTS & SERVICES
# ══════════════════════════════════════════════════════════════════════════════
Write-Host "[20/20] Open ports & services..." -ForegroundColor White
$portsReport = @()
Safe-Run {
    $listeners = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Sort-Object LocalPort | Select-Object -First 30
    $portsReport += "Listening TCP ports:"
    foreach ($l in $listeners) {
        $proc = Get-Process -Id $l.OwningProcess -ErrorAction SilentlyContinue
        $portsReport += "  :$($l.LocalPort) [$($l.LocalAddress)] — PID $($l.OwningProcess) ($($proc.Name))"
        if ($l.LocalAddress -eq "0.0.0.0" -and $l.LocalPort -notin @(80,443,135,445,5040)) {
            Add-Finding "MEDIUM" "Network" "Service listening on all interfaces: :$($l.LocalPort) ($($proc.Name))" `
                "Bound to 0.0.0.0 — accessible from network, not just localhost." "" `
                "Bind to 127.0.0.1 if only local access is needed."
        }
    }
}
Add-Section "Open Ports & Services" ($portsReport -join "`n")

# ══════════════════════════════════════════════════════════════════════════════
# GENERATE HTML REPORT
# ══════════════════════════════════════════════════════════════════════════════
Write-Host "`nGenerating HTML report..." -ForegroundColor Green

$counts = @{CRITICAL=0;HIGH=0;MEDIUM=0;LOW=0;INFO=0;PASS=0}
foreach ($f in $Findings) { $counts[$f.Sev]++ }

$sevColors = @{CRITICAL="#ef4444";HIGH="#f97316";MEDIUM="#eab308";LOW="#22c55e";INFO="#3b82f6";PASS="#22c55e"}
$sevBg     = @{CRITICAL="#1a0000";HIGH="#1a0800";MEDIUM="#1a1400";LOW="#001a00";INFO="#00081a";PASS="#001a00"}

$findingsHtml = ($Findings | ForEach-Object {
    $c  = $sevColors[$_.Sev]
    $bg = $sevBg[$_.Sev]
    $sev = ConvertTo-HtmlSafe $_.Sev
    $cat = ConvertTo-HtmlSafe $_.Cat
    $title = ConvertTo-HtmlSafe $_.Title
    $fix = ConvertTo-HtmlSafe $_.Fix
    $path = ConvertTo-HtmlSafe $_.Path
    $detail = ConvertTo-HtmlSafe $_.Detail
    $fixHtml  = if ($_.Fix)  { "<div style='color:#22c55e;font-size:12px;margin-top:8px;padding-top:8px;border-top:1px solid #1e293b;'>→ FIX: $fix</div>" } else {""}
    $pathHtml = if ($_.Path) { "<div style='color:#475569;font-size:11px;font-family:monospace;margin-top:4px;word-break:break-all;'>$path</div>" } else {""}
    $detailHtml = if ($_.Detail) { "<div style='color:#94a3b8;font-size:13px;line-height:1.5;margin-top:4px;white-space:pre-wrap;'>$detail</div>" } else {""}
    @"
<div style="background:$bg;border-left:4px solid $c;padding:14px 16px;margin:8px 0;border-radius:4px;">
  <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
    <span style="background:$c;color:#000;padding:2px 10px;border-radius:3px;font-size:11px;font-weight:800;">$sev</span>
    <span style="color:#475569;font-size:11px;font-weight:600;">$cat</span>
  </div>
  <div style="color:#f1f5f9;font-weight:700;font-size:14px;">$title</div>
  $detailHtml$pathHtml$fixHtml
</div>
"@
}) -join ""

$sectionsHtml = ($Sections | ForEach-Object {
    $escaped = [System.Web.HttpUtility]::HtmlEncode($_.Content)
    @"
<details style="margin:8px 0;background:#0f172a;border:1px solid #1e293b;border-radius:6px;">
  <summary style="padding:12px 16px;cursor:pointer;color:#94a3b8;font-size:13px;font-weight:600;list-style:none;">
    ▶ $($_.Name)
  </summary>
  <pre style="padding:12px 16px;color:#64748b;font-size:11px;overflow-x:auto;white-space:pre-wrap;border-top:1px solid #1e293b;margin:0;">$escaped</pre>
</details>
"@
}) -join ""

$duration = [int]((Get-Date) - $StartTime).TotalSeconds
$totalFindings = $Findings.Count

$html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Shadow313 NEXUS — Laptop Scan $(Get-Date -Format 'yyyy-MM-dd HH:mm')</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:#020617;color:#e2e8f0;font-family:'Segoe UI',system-ui,sans-serif;padding:28px;max-width:1400px;margin:0 auto}
h1{color:#22c55e;font-size:26px;margin-bottom:4px}
h2{color:#64748b;font-size:13px;font-weight:400;margin-bottom:28px}
h3{color:#e2e8f0;font-size:16px;margin:32px 0 14px;padding-bottom:8px;border-bottom:1px solid #1e293b}
.stats{display:flex;gap:14px;margin-bottom:28px;flex-wrap:wrap}
.stat{background:#0f172a;border:1px solid #1e293b;border-radius:10px;padding:18px 26px;text-align:center;min-width:110px}
.stat-n{font-size:36px;font-weight:900;line-height:1}
.stat-l{font-size:11px;color:#475569;margin-top:6px;font-weight:600;text-transform:uppercase;letter-spacing:.05em}
.c{color:#ef4444}.h{color:#f97316}.m{color:#eab308}.l{color:#22c55e}.i{color:#3b82f6}
details summary::-webkit-details-marker{display:none}
details[open] summary{color:#e2e8f0}
.footer{margin-top:40px;color:#1e293b;font-size:11px;text-align:center;padding-top:16px;border-top:1px solid #0f172a}
</style>
</head>
<body>
<h1>◈ SHADOW313 NEXUS — Complete Laptop Security Scan</h1>
<h2>$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') · Host: $env:COMPUTERNAME · User: $env:USERNAME · Duration: ${duration}s · $totalFindings findings</h2>

<div class="stats">
  <div class="stat"><div class="stat-n c">$($counts.CRITICAL)</div><div class="stat-l">Critical</div></div>
  <div class="stat"><div class="stat-n h">$($counts.HIGH)</div><div class="stat-l">High</div></div>
  <div class="stat"><div class="stat-n m">$($counts.MEDIUM)</div><div class="stat-l">Medium</div></div>
  <div class="stat"><div class="stat-n l">$($counts.LOW)</div><div class="stat-l">Low</div></div>
  <div class="stat"><div class="stat-n i">$($counts.INFO)</div><div class="stat-l">Info</div></div>
  <div class="stat"><div class="stat-n" style="color:#22c55e">$($counts.PASS)</div><div class="stat-l">Pass</div></div>
</div>

<h3>Security Findings ($totalFindings total)</h3>
$findingsHtml

<h3>Detailed Scan Data (click to expand)</h3>
$sectionsHtml

<div class="footer">Shadow313 NEXUS v4.0.0 · Laptop Security Scan · $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') · $totalFindings findings in ${duration}s</div>
</body>
</html>
"@

# Write report
$outPath = Join-Path $OutputDir $OutputFile
Add-Type -AssemblyName System.Web
try {
    New-Item -ItemType Directory -Path $OutputDir -Force -ErrorAction Stop | Out-Null
    $html | Out-File -FilePath $outPath -Encoding UTF8 -Force -ErrorAction Stop
    if (-not (Test-Path -LiteralPath $outPath -PathType Leaf)) {
        throw "Report file was not created: $outPath"
    }
}
catch {
    Write-Error "Unable to write scan report '$outPath': $($_.Exception.Message)"
    exit 1
}

Write-Host "`n╔══════════════════════════════════════════════════════╗" -ForegroundColor Green
Write-Host "║  SCAN COMPLETE                                        ║" -ForegroundColor Green
Write-Host "╚══════════════════════════════════════════════════════╝" -ForegroundColor Green
Write-Host "  Report : $outPath" -ForegroundColor Cyan
Write-Host "  CRITICAL: $($counts.CRITICAL)  HIGH: $($counts.HIGH)  MEDIUM: $($counts.MEDIUM)  LOW: $($counts.LOW)" -ForegroundColor White
Write-Host "  Duration: ${duration}s`n" -ForegroundColor Gray
Invoke-Item $outPath
