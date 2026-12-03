<#
.SYNOPSIS
    Windows Build Review Script - Security Configuration Assessment

.DESCRIPTION
    Performs a security configuration review of Windows workstations and servers
    based on CIS Benchmarks, DISA STIGs, NCSC guidance and common build review
    findings. Designed for authorised penetration testing and security
    assessments only.

.PARAMETER OutputPath
    Text report path, or a directory to write the report into. Defaults to the
    current directory (or the script directory when started from System32).

.PARAMETER HTMLReport
    Also write an interactive HTML report (<report>.html).

.PARAMETER Json
    Also write findings as JSON (<report>.json).

.PARAMETER Csv
    Also write findings as CSV (<report>.csv).

.PARAMETER AllFormats
    Shorthand for -HTMLReport -Json -Csv.

.PARAMETER SkipPrivEsc
    Skip the privilege escalation phase (service, task and ACL analysis).

.PARAMETER SkipUpdates
    Skip the Windows Update search for pending updates (slow, may need network).

.PARAMETER SkipSysvol
    Skip searching SYSVOL for Group Policy Preference passwords.

.PARAMETER Quiet
    No console output; write the report files only.

.EXAMPLE
    .\Windows-Build-Review.ps1

.EXAMPLE
    .\Windows-Build-Review.ps1 -OutputPath C:\Temp\ -AllFormats

.NOTES
    Version:  3.0.0
    Requires: Windows PowerShell 5.1 or PowerShell 7+
    Run as Administrator for complete results.
    Exit codes: 0 = no Critical/High findings, 1 = High present, 2 = Critical present
#>

[CmdletBinding()]
param(
    [string]$OutputPath = "",
    [switch]$HTMLReport,
    [switch]$Json,
    [switch]$Csv,
    [switch]$AllFormats,
    [switch]$SkipPrivEsc,
    [switch]$SkipUpdates,
    [switch]$SkipSysvol,
    [switch]$Quiet
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

#===============================================================================
# Configuration
#===============================================================================
$Script:Version = '3.0.0'
$Script:Title = 'Windows Build Review'
$Script:Timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$Script:Hostname = $env:COMPUTERNAME
$Script:Report = New-Object System.Text.StringBuilder
$Script:Findings = New-Object System.Collections.Generic.List[object]
$Script:CurrentSection = 'General'
$Script:Seq = 0
$Script:LastFinding = $null
$Script:OS = $null
$Script:IsServer = $false
$Script:IsDC = $false
$Script:ThirdPartyAV = @()
$Script:SysmonPresent = $false
$Script:ExitCode = 0

$Script:IsAdmin = $false
$Script:CurrentSid = $null
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $Script:CurrentSid = $identity.User.Value
    $Script:IsAdmin = ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
catch { }

if ($AllFormats) { $HTMLReport = $true; $Json = $true; $Csv = $true }

$defaultName = "Windows-Review-$($Script:Hostname)-$($Script:Timestamp).txt"
if ([string]::IsNullOrEmpty($OutputPath)) {
    $baseDir = $PWD.Path
    # Elevated launches start in System32; keep reports next to the script instead.
    if ($baseDir -like "$env:SystemRoot*" -and $PSScriptRoot) { $baseDir = $PSScriptRoot }
    $OutputPath = Join-Path $baseDir $defaultName
}
elseif (Test-Path -LiteralPath $OutputPath -PathType Container) {
    $OutputPath = Join-Path $OutputPath $defaultName
}
# .NET file APIs resolve relative paths against the process directory, not $PWD.
if (-not [System.IO.Path]::IsPathRooted($OutputPath)) { $OutputPath = Join-Path $PWD.Path $OutputPath }
$Script:OutputBase = $OutputPath -replace '\.txt$', ''

# Well-known low-privileged principals: Everyone, Anonymous, Network,
# Interactive, Authenticated Users, BUILTIN\Users, BUILTIN\Guests.
$Script:LowPrivSids = @('S-1-1-0', 'S-1-5-7', 'S-1-5-2', 'S-1-5-4', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-32-546')
# WriteData/AddFile, AppendData/AddSubdirectory, WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE
$Script:WriteMask = 0x500C0006

#===============================================================================
# Output functions
#===============================================================================
function Write-Line {
    param([string]$Text = '', [string]$Color = 'Gray')
    [void]$Script:Report.AppendLine($Text)
    if (-not $Quiet) { Write-Host $Text -ForegroundColor $Color }
}

function Write-Banner {
    param([string]$Text)
    $line = '=' * 80
    Write-Line ''
    Write-Line $line 'Cyan'
    Write-Line " $Text" 'Cyan'
    Write-Line $line 'Cyan'
}

function Write-Section {
    param([string]$Text)
    $Script:CurrentSection = $Text
    Write-Line ''
    Write-Line "--- $Text ---" 'Magenta'
    Write-Line ''
}

function Write-SubSection {
    param([string]$Text)
    Write-Line ''
    Write-Line ">> $Text" 'Yellow'
}

function Write-Finding {
    param(
        [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Check', 'Info', 'Pass')]
        [string]$Severity,
        [string]$Title,
        [string]$Detail = ''
    )
    $colors = @{ Critical = 'Red'; High = 'DarkYellow'; Medium = 'Yellow'; Low = 'Cyan'; Check = 'Magenta'; Info = 'Blue'; Pass = 'Green' }
    $tag = "[$($Severity.ToUpper())]"
    $Title = ($Title -split "`r?`n")[0].Trim()

    $Script:Seq++
    $finding = [PSCustomObject]@{
        Id       = 'WIN-{0:D3}' -f $Script:Seq
        Severity = $Severity.ToUpper()
        Section  = $Script:CurrentSection
        Title    = $Title
        Detail   = $Detail
        Evidence = New-Object System.Collections.Generic.List[string]
    }
    $Script:Findings.Add($finding)
    $Script:LastFinding = $finding

    [void]$Script:Report.AppendLine("$tag $Title")
    if (-not $Quiet) {
        Write-Host "$tag " -ForegroundColor $colors[$Severity] -NoNewline
        Write-Host $Title
    }
    if ($Detail) {
        [void]$Script:Report.AppendLine("    $Detail")
        if (-not $Quiet) { Write-Host "    $Detail" -ForegroundColor DarkGray }
    }
}

# Print evidence lines and attach them to the most recent finding.
function Write-Evidence {
    param([object]$Data, [int]$Max = 0)
    if ($null -eq $Data) { return }
    if ($Data -is [string]) { $text = $Data } else { $text = ($Data | Out-String -Width 220) }
    $lines = @($text -split "`r?`n" | Where-Object { $_.Trim() })
    $total = $lines.Count
    if ($Max -gt 0 -and $total -gt $Max) { $lines = $lines[0..($Max - 1)] }
    foreach ($line in $lines) {
        [void]$Script:Report.AppendLine("    $line")
        if (-not $Quiet) { Write-Host "    $line" -ForegroundColor DarkGray }
        if ($Script:LastFinding -and $Script:LastFinding.Evidence.Count -lt 200) {
            $Script:LastFinding.Evidence.Add($line.Trim())
        }
    }
    if ($Max -gt 0 -and $total -gt $Max) {
        Write-Line "    ... and $($total - $Max) more" 'DarkGray'
    }
}

#===============================================================================
# Helpers
#===============================================================================
function Get-RegValue {
    param([string]$Path, [string]$Name)
    try { return (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name }
    catch { return $null }
}

# Group Policy value first, then the local setting.
function Get-PolicyValue {
    param([string]$PolicyPath, [string]$LocalPath, [string]$Name)
    $v = Get-RegValue $PolicyPath $Name
    if ($null -eq $v -and $LocalPath) { $v = Get-RegValue $LocalPath $Name }
    return $v
}

function Test-Command { param([string]$Name) return [bool](Get-Command $Name -ErrorAction SilentlyContinue) }

# Identities in the low-privileged set that can write to / take over a path.
function Get-WeakWriteAccess {
    param([string]$Path)
    $result = @()
    if (-not $Path) { return $result }
    try { $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop } catch { return $result }
    foreach ($ace in $acl.Access) {
        if ($ace.AccessControlType -ne 'Allow') { continue }
        if ($ace.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
        $mask = [int64]$ace.FileSystemRights.value__
        if (-not ($mask -band $Script:WriteMask)) { continue }
        $sid = $null
        try { $sid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { }
        $low = ($Script:LowPrivSids -contains $sid) -or ((-not $Script:IsAdmin) -and $sid -and $sid -eq $Script:CurrentSid)
        if ($low) { $result += $ace.IdentityReference.Value }
    }
    return @($result | Select-Object -Unique)
}

function Get-ExecutablePath {
    param([string]$CommandLine)
    if (-not $CommandLine) { return $null }
    $c = [Environment]::ExpandEnvironmentVariables($CommandLine.Trim())
    if ($c -match '^"([^"]+)"') { return $Matches[1] }
    if ($c -match '^(.+?\.(exe|com|bat|cmd|ps1|vbs|dll|sys))(\s|$|,)') { return $Matches[1] }
    return ($c -split '\s+')[0]
}

function Get-DaysUntil { param([datetime]$Date) return [int]($Date - (Get-Date)).TotalDays }

function Get-SecPolicy {
    if (-not $Script:IsAdmin) { return $null }
    $tmp = Join-Path $env:TEMP ("secpol-{0}.inf" -f $PID)
    try {
        & secedit.exe /export /cfg $tmp /areas SECURITYPOLICY /quiet | Out-Null
        $cfg = @{}
        foreach ($line in (Get-Content -LiteralPath $tmp -ErrorAction Stop)) {
            if ($line -match '^\s*([^=;\[]+?)\s*=\s*(.*)$') { $cfg[$Matches[1]] = $Matches[2].Trim() }
        }
        return $cfg
    }
    catch { return $null }
    finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
}

#===============================================================================
# PHASE 1: OPERATING SYSTEM AND PATCH LEVEL
#===============================================================================
function Test-OSSupport {
    $os = $Script:OS
    $build = [int]$os.BuildNumber
    $caption = [string]$os.Caption
    $enterprise = $caption -match 'Enterprise|Education'
    $ltsc = $caption -match 'LTSC|LTSB'
    $end = $null; $label = $caption

    if ($Script:IsServer) {
        $serverEnd = @{
            6001 = '2020-01-14'; 6002 = '2020-01-14'; 7600 = '2020-01-14'; 7601 = '2020-01-14'
            9200 = '2023-10-10'; 9600 = '2023-10-10'; 14393 = '2027-01-12'; 17763 = '2029-01-09'
            20348 = '2031-10-14'; 26100 = '2034-10-10'
        }
        if ($serverEnd.ContainsKey($build)) { $end = [datetime]$serverEnd[$build] }
        elseif ($build -lt 26100 -and $build -gt 14393) { $end = [datetime]'2024-01-01' ; $label = "$caption (Semi-Annual Channel build $build)" }
        if (($build -eq 9200 -or $build -eq 9600) -and (Get-Date) -lt [datetime]'2026-10-13') {
            Write-Finding -Severity 'High' -Title 'Windows Server 2012/2012 R2 is past end of support' -Detail 'Security updates only via Extended Security Updates (ESU) until 2026-10-13 - verify ESU enrolment'
            return
        }
    }
    elseif ($caption -match 'Windows (XP|Vista|7|8)\b' -or $build -lt 10240) {
        Write-Finding -Severity 'Critical' -Title "End-of-Life Operating System: $caption" -Detail 'No longer receives security updates'
        return
    }
    elseif ($build -lt 22000) {
        # Windows 10
        if ($ltsc) {
            $ltscEnd = @{ 10240 = '2025-10-14'; 14393 = '2026-10-13'; 17763 = '2029-01-09'; 19044 = '2027-01-12'; 19045 = '2027-01-12' }
            if ($ltscEnd.ContainsKey($build)) { $end = [datetime]$ltscEnd[$build] }
        }
        elseif ($build -ge 19045) { $end = [datetime]'2025-10-14'; $label = "$caption 22H2" }
        else { $end = [datetime]'2024-06-11' }
        if ($end -and (Get-Date) -gt $end -and -not $ltsc -and $build -ge 19045) {
            Write-Finding -Severity 'High' -Title 'Windows 10 reached end of support on 2025-10-14' -Detail 'Security updates only via Extended Security Updates (ESU) - verify enrolment and plan migration to Windows 11'
            return
        }
    }
    else {
        # Windows 11: consumer (Home/Pro) end, Enterprise/Education end
        $win11 = @{
            22000 = @('2023-10-10', '2024-10-08'); 22621 = @('2024-10-08', '2025-10-14')
            22631 = @('2025-11-11', '2026-11-10'); 26100 = @('2026-10-13', '2027-10-12')
            26200 = @('2027-10-12', '2028-10-10')
        }
        if ($ltsc -and $build -eq 26100) { $end = [datetime]'2029-10-09' }
        elseif ($win11.ContainsKey($build)) {
            $idx = 0; if ($enterprise) { $idx = 1 }
            $end = [datetime]$win11[$build][$idx]
        }
        elseif ($build -gt 26200) {
            Write-Finding -Severity 'Pass' -Title "Windows build $build is newer than the releases known to this script"
            return
        }
    }

    if (-not $end) {
        Write-Finding -Severity 'Check' -Title "Support status of $caption (build $build) not evaluated" -Detail 'Verify against the Microsoft lifecycle page'
        return
    }
    $days = Get-DaysUntil $end
    if ($days -lt 0) {
        Write-Finding -Severity 'Critical' -Title "End-of-Life Operating System: $label (build $build)" -Detail ('Support ended {0:yyyy-MM-dd}; no further security updates' -f $end)
    }
    elseif ($days -lt 180) {
        Write-Finding -Severity 'Low' -Title ('{0} reaches end of support on {1:yyyy-MM-dd}' -f $label, $end) -Detail 'Plan an upgrade'
    }
    else {
        Write-Finding -Severity 'Pass' -Title ('{0} is in support until {1:yyyy-MM-dd}' -f $label, $end)
    }
}

function Invoke-Phase1-PatchLevel {
    Write-Banner 'PHASE 1: OPERATING SYSTEM AND PATCH LEVEL'

    Write-Section '1.1 Operating System Information'
    try {
        $os = $Script:OS
        $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        $displayVersion = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'DisplayVersion'
        $ubr = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'UBR'
        Write-Finding -Severity 'Info' -Title "Operating System: $($os.Caption) $displayVersion"
        Write-Finding -Severity 'Info' -Title "Version: $($os.Version) (Build $($os.BuildNumber).$ubr)"
        Write-Finding -Severity 'Info' -Title "Architecture: $($os.OSArchitecture)"
        Write-Finding -Severity 'Info' -Title "Install Date: $($os.InstallDate)"
        Write-Finding -Severity 'Info' -Title "Last Boot: $($os.LastBootUpTime)"
        $role = 'Workstation'; if ($Script:IsDC) { $role = 'Domain Controller' } elseif ($Script:IsServer) { $role = 'Server' }
        Write-Finding -Severity 'Info' -Title "Role: $role"
        if ($cs.PartOfDomain) { Write-Finding -Severity 'Info' -Title "Domain: $($cs.Domain)" }
        else { Write-Finding -Severity 'Info' -Title "Workgroup: $($cs.Workgroup) (not domain joined)" }
        $hv = $cs.HypervisorPresent
        if ($hv) { Write-Finding -Severity 'Info' -Title "Virtual machine / hypervisor present: $($cs.Manufacturer) $($cs.Model)" }
        Test-OSSupport
    }
    catch {
        Write-Finding -Severity 'Check' -Title "Could not retrieve OS information: $($_.Exception.Message)"
    }

    Write-Section '1.2 Installed Hotfixes'
    try {
        $hotfixes = @(Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending)
        Write-Finding -Severity 'Info' -Title "Hotfixes with an install date: $($hotfixes.Count)"
        if ($hotfixes.Count -gt 0) {
            Write-Evidence ($hotfixes | Select-Object -First 10 | Format-Table HotFixID, Description, InstalledOn -AutoSize)
            $last = $hotfixes[0].InstalledOn
            $days = [int]((Get-Date) - $last).TotalDays
            if ($days -gt 90) {
                Write-Finding -Severity 'High' -Title "System not patched in $days days" -Detail "Last update: $($last.ToString('yyyy-MM-dd'))"
            }
            elseif ($days -gt 35) {
                Write-Finding -Severity 'Medium' -Title "System not patched in $days days" -Detail "Last update: $($last.ToString('yyyy-MM-dd')); monthly cumulative updates are expected"
            }
            else {
                Write-Finding -Severity 'Pass' -Title "Updates installed within the last 35 days" -Detail "Last update: $($last.ToString('yyyy-MM-dd'))"
            }
        }
    }
    catch {
        Write-Finding -Severity 'Check' -Title 'Could not retrieve hotfix information'
    }

    Write-Section '1.3 Pending Updates'
    if ($SkipUpdates) {
        Write-Finding -Severity 'Info' -Title 'Skipped (-SkipUpdates)'
    }
    else {
        try {
            $session = New-Object -ComObject Microsoft.Update.Session -ErrorAction Stop
            $searcher = $session.CreateUpdateSearcher()
            $pending = @($searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0").Updates)
            if ($pending.Count -gt 0) {
                $security = @($pending | Where-Object { $_.MsrcSeverity -in @('Critical', 'Important') })
                if ($security.Count -gt 0) {
                    Write-Finding -Severity 'High' -Title "$($security.Count) Critical/Important security update(s) pending ($($pending.Count) total)"
                    Write-Evidence (($security | Select-Object -First 10 | ForEach-Object { "$($_.MsrcSeverity): $($_.Title)" }) -join "`n")
                }
                else {
                    Write-Finding -Severity 'Medium' -Title "$($pending.Count) pending update(s)"
                    Write-Evidence (($pending | Select-Object -First 10 | ForEach-Object { $_.Title }) -join "`n")
                }
            }
            else {
                Write-Finding -Severity 'Pass' -Title 'No pending updates reported by Windows Update'
            }
        }
        catch {
            Write-Finding -Severity 'Check' -Title 'Could not search for pending updates' -Detail 'Windows Update service or network access may be unavailable'
        }
    }

    Write-Section '1.4 Update Configuration'
    $au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    $wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    if ((Get-RegValue $au 'NoAutoUpdate') -eq 1) {
        Write-Finding -Severity 'Medium' -Title 'Automatic Updates disabled by policy (NoAutoUpdate = 1)' -Detail 'Confirm an alternative patch management tool is in use'
    }
    $wsus = Get-RegValue $wu 'WUServer'
    if ($wsus -and (Get-RegValue $au 'UseWUServer') -eq 1) {
        if ($wsus -match '^http://') {
            Write-Finding -Severity 'High' -Title "WSUS server uses plain HTTP: $wsus" -Detail 'Updates can be intercepted and replaced (WSUSpect / WSUS MITM); use HTTPS'
        }
        else {
            Write-Finding -Severity 'Pass' -Title "WSUS server uses HTTPS: $wsus"
        }
    }

    Write-Section '1.5 Installed Software'
    try {
        $software = @()
        foreach ($path in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
            $software += Get-ItemProperty $path -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | Select-Object DisplayName, DisplayVersion, Publisher
        }
        $software = @($software | Sort-Object DisplayName -Unique)
        Write-Finding -Severity 'Info' -Title "Installed applications: $($software.Count)"
        Write-Evidence ($software | Format-Table DisplayName, DisplayVersion, Publisher -AutoSize) 60

        $risky = @($software | Where-Object {
                $_.DisplayName -match 'Java(\(TM\))? [678]\b|Java [678] Update|Adobe Flash|Adobe Reader (9|X|XI|2015|2017)|Silverlight|QuickTime|Internet Explorer|Python 2\.|WinRAR [1-5]\.|7-Zip ([0-9]|1[0-9]|2[0-3])\.|PuTTY release 0\.([0-7][0-9]|80)\b'
            })
        if ($risky.Count -gt 0) {
            Write-Finding -Severity 'High' -Title 'Outdated or high-risk software installed' -Detail 'End-of-life products or versions with known exploited vulnerabilities; verify versions'
            Write-Evidence (($risky | ForEach-Object { "$($_.DisplayName) $($_.DisplayVersion)" }) -join "`n")
        }
        else {
            Write-Finding -Severity 'Pass' -Title 'No well-known end-of-life software detected'
        }

        $remote = @($software | Where-Object { $_.DisplayName -match 'TeamViewer|AnyDesk|VNC|ScreenConnect|ConnectWise Control|Splashtop|RustDesk|LogMeIn|GoTo Resolve|Atera|Chrome Remote Desktop' })
        if ($remote.Count -gt 0) {
            Write-Finding -Severity 'Low' -Title 'Third-party remote access software installed' -Detail 'Confirm it is approved and centrally managed; frequently abused for persistence'
            Write-Evidence (($remote | ForEach-Object { "$($_.DisplayName) $($_.DisplayVersion)" }) -join "`n")
        }
    }
    catch {
        Write-Finding -Severity 'Check' -Title 'Could not enumerate installed software'
    }
}

#===============================================================================
# PHASE 2: USER AND ACCOUNT REVIEW
#===============================================================================
function Invoke-Phase2-UserReview {
    Write-Banner 'PHASE 2: USER AND ACCOUNT REVIEW'

    Write-Section '2.1 Local User Accounts'
    if ($Script:IsDC) {
        Write-Finding -Severity 'Info' -Title 'Domain controller: local accounts are domain accounts - review AD separately (e.g. PingCastle, BloodHound)'
    }
    try {
        $users = @(Get-LocalUser -ErrorAction Stop)
        Write-Finding -Severity 'Info' -Title "Local user accounts: $($users.Count)"
        Write-Evidence ($users | Format-Table Name, Enabled, PasswordRequired, PasswordExpires, PasswordLastSet, LastLogon -AutoSize)

        $admin = $users | Where-Object { $_.SID -like '*-500' }
        if ($admin) {
            if ($admin.Enabled) {
                if ($admin.Name -eq 'Administrator') {
                    Write-Finding -Severity 'Medium' -Title 'Built-in Administrator account enabled with its default name' -Detail 'Disable it, or rename it and manage its password with LAPS'
                }
                else {
                    Write-Finding -Severity 'Low' -Title "Built-in Administrator account enabled (renamed to '$($admin.Name)')"
                }
                if ($admin.PasswordLastSet -and ((Get-Date) - $admin.PasswordLastSet).TotalDays -gt 365) {
                    Write-Finding -Severity 'Medium' -Title "Built-in Administrator password is $([int]((Get-Date) - $admin.PasswordLastSet).TotalDays) days old" -Detail 'Indicates it is not managed by LAPS'
                }
            }
            else {
                Write-Finding -Severity 'Pass' -Title 'Built-in Administrator account is disabled'
            }
        }

        $guest = $users | Where-Object { $_.SID -like '*-501' }
        if ($guest -and $guest.Enabled) {
            Write-Finding -Severity 'High' -Title 'Guest account is enabled'
        }
        else {
            Write-Finding -Severity 'Pass' -Title 'Guest account is disabled'
        }

        $noPass = @($users | Where-Object { $_.Enabled -and -not $_.PasswordRequired })
        if ($noPass.Count -gt 0) {
            Write-Finding -Severity 'High' -Title 'Enabled accounts that do not require a password' -Detail 'PASSWD_NOTREQD allows an empty password to be set'
            Write-Evidence (($noPass | ForEach-Object { $_.Name }) -join "`n")
        }

        $neverExpire = @($users | Where-Object { $_.Enabled -and $null -eq $_.PasswordExpires })
        if ($neverExpire.Count -gt 0) {
            Write-Finding -Severity 'Low' -Title "Enabled accounts with non-expiring passwords: $($neverExpire.Count)"
            Write-Evidence (($neverExpire | ForEach-Object { $_.Name }) -join "`n") 15
        }

        $stale = @($users | Where-Object { $_.Enabled -and $_.LastLogon -and ((Get-Date) - $_.LastLogon).TotalDays -gt 90 })
        if ($stale.Count -gt 0) {
            Write-Finding -Severity 'Low' -Title "Enabled accounts unused for 90+ days: $($stale.Count)"
            Write-Evidence (($stale | ForEach-Object { "$($_.Name) (last logon $($_.LastLogon.ToString('yyyy-MM-dd')))" }) -join "`n")
        }
    }
    catch {
        Write-Finding -Severity 'Check' -Title 'Get-LocalUser unavailable - falling back to net user'
        Write-Evidence ((& net.exe user 2>$null) -join "`n")
    }

    Write-Section '2.2 Local Group Membership'
    try {
        $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)
        Write-Finding -Severity 'Info' -Title "Local Administrators group members: $($admins.Count)"
        Write-Evidence ($admins | Format-Table Name, ObjectClass, PrincipalSource -AutoSize)
        if ($admins.Count -gt 5) {
            Write-Finding -Severity 'Medium' -Title "Excessive local administrators ($($admins.Count) members)"
        }
        $broad = @($admins | Where-Object { $_.Name -match '\\Domain Users$|\\Authenticated Users$|\\Everyone$|\\INTERACTIVE$' })
        if ($broad.Count -gt 0) {
            Write-Finding -Severity 'Critical' -Title 'Broad groups are local administrators' -Detail 'Every user is effectively an administrator'
            Write-Evidence (($broad | ForEach-Object { $_.Name }) -join "`n")
        }
        foreach ($g in @(@{ Sid = 'S-1-5-32-555'; Name = 'Remote Desktop Users' }, @{ Sid = 'S-1-5-32-580'; Name = 'Remote Management Users' }, @{ Sid = 'S-1-5-32-551'; Name = 'Backup Operators' })) {
            $m = @(Get-LocalGroupMember -SID $g.Sid -ErrorAction SilentlyContinue)
            if ($m.Count -gt 0) {
                $sev = 'Info'; if ($g.Name -eq 'Backup Operators') { $sev = 'Medium' }
                Write-Finding -Severity $sev -Title "$($g.Name): $($m.Count) member(s)"
                Write-Evidence (($m | ForEach-Object { $_.Name }) -join "`n")
            }
        }
    }
    catch {
        Write-Finding -Severity 'Check' -Title 'Could not enumerate local groups'
        Write-Evidence ((& net.exe localgroup Administrators 2>$null) -join "`n")
    }

    Write-Section '2.3 Password and Lockout Policy'
    $sec = Get-SecPolicy
    if ($sec) {
        Write-Finding -Severity 'Info' -Title 'Local security policy (domain accounts follow the domain policy - see net accounts /domain)'
        $minLen = [int]$sec['MinimumPasswordLength']
        if ($minLen -lt 14) { Write-Finding -Severity 'Medium' -Title "Minimum password length is $minLen" -Detail 'CIS recommends 14 or more' }
        else { Write-Finding -Severity 'Pass' -Title "Minimum password length: $minLen" }
        if ($sec['PasswordComplexity'] -eq '0') { Write-Finding -Severity 'Medium' -Title 'Password complexity is not required' }
        else { Write-Finding -Severity 'Pass' -Title 'Password complexity is required' }
        if ($sec['ClearTextPassword'] -eq '1') { Write-Finding -Severity 'High' -Title 'Passwords stored with reversible encryption' }
        $lockout = [int]$sec['LockoutBadCount']
        if ($lockout -eq 0) { Write-Finding -Severity 'Medium' -Title 'Account lockout threshold is not configured' -Detail 'Unlimited password guessing against local accounts' }
        elseif ($lockout -gt 10) { Write-Finding -Severity 'Low' -Title "Account lockout threshold is high: $lockout" -Detail 'CIS recommends 5 or fewer' }
        else { Write-Finding -Severity 'Pass' -Title "Account lockout threshold: $lockout" }
        if ($sec['PasswordHistorySize'] -and [int]$sec['PasswordHistorySize'] -lt 12) {
            Write-Finding -Severity 'Low' -Title "Password history is $($sec['PasswordHistorySize'])" -Detail 'CIS recommends 24'
        }
        if ($sec['LSAAnonymousNameLookup'] -eq '1') { Write-Finding -Severity 'Medium' -Title 'Anonymous SID/name translation is allowed' }
    }
    else {
        $netAccounts = (& net.exe accounts 2>&1) -join "`n"
        Write-Finding -Severity 'Info' -Title 'Local password policy (net accounts):'
        Write-Evidence $netAccounts
        if ($netAccounts -match 'Minimum password length:\s*(\d+)') {
            $minLen = [int]$Matches[1]
            if ($minLen -lt 14) { Write-Finding -Severity 'Medium' -Title "Minimum password length is $minLen" -Detail 'CIS recommends 14 or more' }
            else { Write-Finding -Severity 'Pass' -Title "Minimum password length: $minLen" }
        }
        if ($netAccounts -match 'Lockout threshold:\s*(\S+)') {
            if ($Matches[1] -eq 'Never') { Write-Finding -Severity 'Medium' -Title 'Account lockout threshold is not configured' }
            elseif ([int]$Matches[1] -gt 10) { Write-Finding -Severity 'Low' -Title "Account lockout threshold is high: $($Matches[1])" }
            else { Write-Finding -Severity 'Pass' -Title "Account lockout threshold: $($Matches[1])" }
        }
    }

    Write-Section '2.4 Automatic Logon and Session Lock'
    $winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $autoLogon = Get-RegValue $winlogon 'AutoAdminLogon'
    $defaultPw = Get-RegValue $winlogon 'DefaultPassword'
    if ($defaultPw) {
        Write-Finding -Severity 'Critical' -Title 'Cleartext auto-logon password stored in the registry' -Detail "Winlogon\DefaultPassword is set for user '$(Get-RegValue $winlogon 'DefaultUserName')'"
    }
    elseif ([string]$autoLogon -eq '1') {
        Write-Finding -Severity 'High' -Title 'Automatic logon is enabled' -Detail "User '$(Get-RegValue $winlogon 'DefaultUserName')' (password may be held as an LSA secret)"
    }
    else {
        Write-Finding -Severity 'Pass' -Title 'Automatic logon is not enabled'
    }
    $timeout = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs'
    if (-not $timeout -or [int]$timeout -eq 0) {
        Write-Finding -Severity 'Low' -Title 'No machine inactivity lock policy (InactivityTimeoutSecs)' -Detail 'CIS recommends 900 seconds or less'
    }
    elseif ([int]$timeout -gt 900) {
        Write-Finding -Severity 'Low' -Title "Machine inactivity lock is $timeout seconds" -Detail 'CIS recommends 900 seconds or less'
    }
    else {
        Write-Finding -Severity 'Pass' -Title "Machine inactivity lock: $timeout seconds"
    }
}

#===============================================================================
# PHASE 3: REMOTE ACCESS
#===============================================================================
function Invoke-Phase3-RemoteAccess {
    Write-Banner 'PHASE 3: REMOTE ACCESS CONFIGURATION'

    Write-Section '3.1 RDP Configuration'
    $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $tsPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $rdpTcp = "$ts\WinStations\RDP-Tcp"
    $deny = Get-PolicyValue $tsPol $ts 'fDenyTSConnections'
    if ($deny -eq 0) {
        $port = Get-RegValue $rdpTcp 'PortNumber'
        Write-Finding -Severity 'Info' -Title "RDP is enabled (port $port)"

        $nla = Get-PolicyValue $tsPol $rdpTcp 'UserAuthentication'
        if ($nla -eq 1) { Write-Finding -Severity 'Pass' -Title 'Network Level Authentication (NLA) is required' }
        else { Write-Finding -Severity 'High' -Title 'Network Level Authentication (NLA) is not required' -Detail 'Exposes the logon screen pre-authentication (BlueKeep-class bugs, credential prompts)' }

        $secLayer = Get-PolicyValue $tsPol $rdpTcp 'SecurityLayer'
        $layers = @{ 0 = 'RDP'; 1 = 'Negotiate'; 2 = 'TLS' }
        if ($null -ne $secLayer) {
            if ($secLayer -lt 2) { Write-Finding -Severity 'Medium' -Title "RDP security layer: $($layers[[int]$secLayer])" -Detail 'Enforce TLS (SecurityLayer = 2) to prevent RDP-native MITM' }
            else { Write-Finding -Severity 'Pass' -Title 'RDP security layer: TLS' }
        }

        $enc = Get-PolicyValue $tsPol $rdpTcp 'MinEncryptionLevel'
        $levels = @{ 1 = 'Low'; 2 = 'Client Compatible'; 3 = 'High'; 4 = 'FIPS' }
        if ($enc) {
            if ($enc -lt 3) { Write-Finding -Severity 'Medium' -Title "RDP encryption level: $($levels[[int]$enc])" -Detail 'Set to High or FIPS' }
            else { Write-Finding -Severity 'Pass' -Title "RDP encryption level: $($levels[[int]$enc])" }
        }

        $certHash = Get-RegValue $rdpTcp 'SSLCertificateSHA1Hash'
        if (-not $certHash) { Write-Finding -Severity 'Low' -Title 'RDP uses a self-signed certificate' -Detail 'Clients cannot verify the server identity; deploy a CA-issued certificate' }

        if ((Get-RegValue $tsPol 'DisablePasswordSaving') -ne 1) {
            Write-Finding -Severity 'Low' -Title 'RDP clients are allowed to save passwords'
        }
    }
    else {
        Write-Finding -Severity 'Pass' -Title 'RDP is disabled'
    }

    Write-Section '3.2 WinRM Configuration'
    try {
        $winrm = Get-Service WinRM -ErrorAction Stop
        if ($winrm.Status -eq 'Running') {
            Write-Finding -Severity 'Info' -Title 'WinRM service is running'
            $svcPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service'
            $unenc = Get-RegValue $svcPol 'AllowUnencryptedTraffic'
            $basic = Get-RegValue $svcPol 'AllowBasic'
            if ($Script:IsAdmin) {
                try {
                    if ($null -eq $unenc) { $unenc = [int]((Get-Item WSMan:\localhost\Service\AllowUnencrypted -ErrorAction Stop).Value -eq 'true') }
                    if ($null -eq $basic) { $basic = [int]((Get-Item WSMan:\localhost\Service\Auth\Basic -ErrorAction Stop).Value -eq 'true') }
                    $listeners = @(Get-ChildItem WSMan:\localhost\Listener -ErrorAction Stop | ForEach-Object { ($_.Keys | Where-Object { $_ -like 'Transport=*' }) -replace 'Transport=', '' })
                    if ($listeners -contains 'HTTPS') { Write-Finding -Severity 'Pass' -Title 'WinRM HTTPS listener configured' }
                    elseif ($listeners -contains 'HTTP') { Write-Finding -Severity 'Low' -Title 'WinRM uses only an HTTP listener' -Detail 'Kerberos/NTLM still encrypt the payload, but HTTPS adds server authentication' }
                }
                catch { }
            }
            if ($unenc -eq 1) { Write-Finding -Severity 'High' -Title 'WinRM allows unencrypted traffic' }
            if ($basic -eq 1) { Write-Finding -Severity 'Medium' -Title 'WinRM allows Basic authentication' }
        }
        else {
            Write-Finding -Severity 'Info' -Title "WinRM service is $($winrm.Status)"
        }
    }
    catch {
        Write-Finding -Severity 'Check' -Title 'Could not check WinRM status'
    }

    Write-Section '3.3 OpenSSH Server'
    $sshd = Get-Service sshd -ErrorAction SilentlyContinue
    if ($sshd) {
        Write-Finding -Severity 'Info' -Title "OpenSSH Server is installed ($($sshd.Status))"
        $cfg = Join-Path $env:ProgramData 'ssh\sshd_config'
        if (Test-Path -LiteralPath $cfg) {
            $content = Get-Content -LiteralPath $cfg -ErrorAction SilentlyContinue | Where-Object { $_ -notmatch '^\s*#' }
            if (-not ($content -match '^\s*PasswordAuthentication\s+no')) {
                Write-Finding -Severity 'Medium' -Title 'OpenSSH password authentication is enabled' -Detail 'Prefer key-based authentication'
            }
            $weak = Get-WeakWriteAccess $cfg
            if ($weak.Count -gt 0) { Write-Finding -Severity 'Critical' -Title 'sshd_config is writable by low-privileged users' -Detail ($weak -join ', ') }
        }
    }
    else {
        Write-Finding -Severity 'Info' -Title 'OpenSSH Server is not installed'
    }
}

#===============================================================================
# PHASE 4: SECURITY CONFIGURATION
#===============================================================================
function Invoke-Phase4-SecurityConfig {
    Write-Banner 'PHASE 4: SECURITY CONFIGURATION'
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'

    Write-Section '4.1 Credential Protection'
    $wdigest = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
    if ($wdigest -eq 1) { Write-Finding -Severity 'Critical' -Title 'WDigest authentication enabled' -Detail 'Cleartext credentials are cached in LSASS memory' }
    elseif ($wdigest -eq 0) { Write-Finding -Severity 'Pass' -Title 'WDigest credential caching is disabled' }
    else { Write-Finding -Severity 'Pass' -Title 'WDigest not configured (disabled by default on Windows 8.1 / 2012 R2 and later)' }

    $ppl = Get-RegValue $lsa 'RunAsPPL'
    if ($ppl -eq 1 -or $ppl -eq 2) { Write-Finding -Severity 'Pass' -Title "LSA Protection (RunAsPPL = $ppl) is enabled" }
    else { Write-Finding -Severity 'High' -Title 'LSA Protection (RunAsPPL) is not enabled' -Detail 'LSASS can be read by credential dumping tools running as administrator' }

    try {
        $dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction Stop
        if ($dg.SecurityServicesRunning -contains 1) { Write-Finding -Severity 'Pass' -Title 'Credential Guard is running' }
        else { Write-Finding -Severity 'Medium' -Title 'Credential Guard is not running' -Detail 'NTLM hashes and Kerberos tickets are not isolated by virtualisation-based security' }
        if ($dg.SecurityServicesRunning -contains 2) { Write-Finding -Severity 'Pass' -Title 'Memory Integrity (HVCI) is running' }
        else { Write-Finding -Severity 'Low' -Title 'Memory Integrity (HVCI) is not running' -Detail 'Vulnerable drivers can be loaded to disable security tooling' }
    }
    catch {
        Write-Finding -Severity 'Check' -Title 'Could not query Device Guard status (requires compatible hardware/OS)'
    }

    $cached = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'CachedLogonsCount'
    if ($null -ne $cached) {
        if ([int]$cached -gt 4) { Write-Finding -Severity 'Low' -Title "Cached domain logons: $cached" -Detail 'CIS recommends 4 or fewer (0-1 on servers)' }
        else { Write-Finding -Severity 'Pass' -Title "Cached domain logons: $cached" }
    }

    if ((Get-RegValue $lsa 'NoLMHash') -eq 0) { Write-Finding -Severity 'High' -Title 'LM hash storage is enabled (NoLMHash = 0)' }
    else { Write-Finding -Severity 'Pass' -Title 'LM hashes are not stored' }

    $lm = Get-RegValue $lsa 'LmCompatibilityLevel'
    $lmLevels = @{
        0 = 'Send LM & NTLM responses'; 1 = 'Send LM & NTLM - use NTLMv2 session security if negotiated'
        2 = 'Send NTLM response only'; 3 = 'Send NTLMv2 response only'
        4 = 'Send NTLMv2 response only. Refuse LM'; 5 = 'Send NTLMv2 response only. Refuse LM & NTLM'
    }
    if ($null -eq $lm) { Write-Finding -Severity 'Low' -Title 'LAN Manager authentication level not configured (OS default 3)' -Detail 'CIS recommends 5: send NTLMv2 only, refuse LM & NTLM' }
    elseif ($lm -lt 3) { Write-Finding -Severity 'High' -Title "Weak LAN Manager authentication level: $lm" -Detail $lmLevels[[int]$lm] }
    elseif ($lm -lt 5) { Write-Finding -Severity 'Low' -Title "LAN Manager authentication level: $lm" -Detail "$($lmLevels[[int]$lm]) - CIS recommends 5" }
    else { Write-Finding -Severity 'Pass' -Title "LAN Manager authentication level: $lm" -Detail $lmLevels[[int]$lm] }

    Write-Section '4.2 Anonymous Access'
    if ((Get-RegValue $lsa 'RestrictAnonymousSAM') -eq 0) { Write-Finding -Severity 'Medium' -Title 'Anonymous enumeration of SAM accounts is allowed (RestrictAnonymousSAM = 0)' }
    else { Write-Finding -Severity 'Pass' -Title 'Anonymous SAM enumeration is restricted' }
    if ((Get-RegValue $lsa 'RestrictAnonymous') -ne 1 -and -not $Script:IsDC) { Write-Finding -Severity 'Low' -Title 'Anonymous enumeration of shares is not restricted (RestrictAnonymous != 1)' }
    if ((Get-RegValue $lsa 'EveryoneIncludesAnonymous') -eq 1) { Write-Finding -Severity 'Medium' -Title 'Everyone permissions apply to anonymous users' }
    if ((Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters' 'RestrictNullSessAccess') -eq 0) {
        Write-Finding -Severity 'High' -Title 'Null session access to named pipes and shares is not restricted'
    }

    Write-Section '4.3 SMB Configuration'
    try {
        $smb = Get-SmbServerConfiguration -ErrorAction Stop
        if ($smb.EnableSMB1Protocol) { Write-Finding -Severity 'High' -Title 'SMBv1 server protocol is enabled' -Detail 'Vulnerable to EternalBlue-class exploits; no longer needed by supported Windows versions' }
        else { Write-Finding -Severity 'Pass' -Title 'SMBv1 server protocol is disabled' }
        if ($smb.RequireSecuritySignature) { Write-Finding -Severity 'Pass' -Title 'SMB server signing is required' }
        else { Write-Finding -Severity 'Medium' -Title 'SMB server signing is not required' -Detail 'Allows NTLM relay to this host' }
        if ($smb.EncryptData) { Write-Finding -Severity 'Pass' -Title 'SMB encryption is required' }
        else { Write-Finding -Severity 'Low' -Title 'SMB encryption is not required' }
    }
    catch {
        Write-Finding -Severity 'Check' -Title 'Could not retrieve SMB server configuration'
    }
    $clientSign = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'RequireSecuritySignature'
    if ($clientSign -eq 1) { Write-Finding -Severity 'Pass' -Title 'SMB client signing is required' }
    else { Write-Finding -Severity 'Low' -Title 'SMB client signing is not required' }
    try {
        $smb1Client = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction Stop
        if ($smb1Client.State -eq 'Enabled') { Write-Finding -Severity 'Medium' -Title 'SMBv1 optional feature is installed' }
    }
    catch { }

    try {
        $shares = @(Get-SmbShare -ErrorAction Stop | Where-Object { $_.Name -notmatch '^(ADMIN|IPC|[A-Z])\$$|^print\$$' })
        if ($shares.Count -gt 0) {
            Write-Finding -Severity 'Info' -Title "Non-default SMB shares: $($shares.Count)"
            Write-Evidence ($shares | Format-Table Name, Path, Description -AutoSize)
            $open = @()
            foreach ($s in $shares) {
                $acc = Get-SmbShareAccess -Name $s.Name -ErrorAction SilentlyContinue |
                    Where-Object { $_.AccessControlType -eq 'Allow' -and $_.AccountName -match 'Everyone|Authenticated Users|\\Users$|Domain Users|ANONYMOUS' }
                foreach ($a in $acc) { $open += "$($s.Name): $($a.AccountName) ($($a.AccessRight))" }
            }
            if ($open.Count -gt 0) {
                Write-Finding -Severity 'Medium' -Title 'SMB shares accessible to broad groups' -Detail 'Review share and NTFS permissions for sensitive data'
                Write-Evidence ($open -join "`n")
            }
        }
    }
    catch { }

    Write-Section '4.4 Name Resolution and Network Protocols'
    if ((Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast') -eq 0) { Write-Finding -Severity 'Pass' -Title 'LLMNR is disabled' }
    else { Write-Finding -Severity 'Medium' -Title 'LLMNR is enabled' -Detail 'Allows name-resolution poisoning (Responder) to capture NTLM hashes' }
    try {
        $nbt = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = True' -ErrorAction Stop | Where-Object { $_.TcpipNetbiosOptions -ne 2 })
        if ($nbt.Count -gt 0) { Write-Finding -Severity 'Medium' -Title "NetBIOS over TCP/IP enabled on $($nbt.Count) adapter(s)" -Detail 'Allows NBT-NS poisoning' }
        else { Write-Finding -Severity 'Pass' -Title 'NetBIOS over TCP/IP is disabled' }
    }
    catch { }
    if ((Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' 'EnableMDNS') -eq 0) { Write-Finding -Severity 'Pass' -Title 'mDNS is disabled' }
    else { Write-Finding -Severity 'Low' -Title 'mDNS is enabled' -Detail 'Can be abused for name-resolution poisoning on the local segment' }
    $wpad = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp' 'DisableWpad'
    if ($wpad -ne 1) { Write-Finding -Severity 'Low' -Title 'WPAD automatic proxy discovery is not disabled' }

    $schannel = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
    $legacy = @()
    foreach ($p in @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1')) {
        $enabled = Get-RegValue "$schannel\$p\Server" 'Enabled'
        $disabledByDefault = Get-RegValue "$schannel\$p\Server" 'DisabledByDefault'
        if ($enabled -ne 0 -and $null -ne $enabled) { $legacy += "$p explicitly enabled" }
        elseif ($null -eq $enabled -and $disabledByDefault -ne 1 -and $p -like 'TLS*' -and [int]$Script:OS.BuildNumber -lt 26100) { $legacy += "$p not disabled (OS default: enabled)" }
    }
    if ($legacy.Count -gt 0) {
        Write-Finding -Severity 'Medium' -Title 'Legacy SSL/TLS protocols available to SChannel servers (RDP, IIS, WinRM HTTPS, LDAPS)'
        Write-Evidence ($legacy -join "`n")
    }
    else { Write-Finding -Severity 'Pass' -Title 'SSL 2.0/3.0 and TLS 1.0/1.1 are disabled for SChannel servers' }

    Write-Section '4.5 User Account Control'
    $sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    if ((Get-RegValue $sys 'EnableLUA') -eq 0) {
        Write-Finding -Severity 'High' -Title 'UAC is disabled' -Detail 'All administrator processes run with a full token'
    }
    else {
        Write-Finding -Severity 'Pass' -Title 'UAC is enabled'
        if ((Get-RegValue $sys 'ConsentPromptBehaviorAdmin') -eq 0) { Write-Finding -Severity 'Medium' -Title 'UAC elevates administrators without prompting' }
        if ((Get-RegValue $sys 'PromptOnSecureDesktop') -eq 0) { Write-Finding -Severity 'Low' -Title 'UAC prompts are not shown on the secure desktop' }
        if ((Get-RegValue $sys 'LocalAccountTokenFilterPolicy') -eq 1) {
            Write-Finding -Severity 'Medium' -Title 'LocalAccountTokenFilterPolicy = 1' -Detail 'Remote UAC filtering disabled: local admin hashes can be used for pass-the-hash'
        }
        if ((Get-RegValue $sys 'FilterAdministratorToken') -ne 1) { Write-Finding -Severity 'Low' -Title 'Admin Approval Mode not applied to the built-in Administrator' }
    }

    Write-Section '4.6 AutoRun and Services'
    $explorer = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
    if ((Get-RegValue $explorer 'NoDriveTypeAutoRun') -eq 255 -or (Get-RegValue $explorer 'NoAutorun') -eq 1) { Write-Finding -Severity 'Pass' -Title 'AutoRun is disabled for all drives' }
    else { Write-Finding -Severity 'Low' -Title 'AutoRun/AutoPlay is not disabled for all drives' }

    $spooler = Get-Service Spooler -ErrorAction SilentlyContinue
    if ($spooler -and $spooler.Status -eq 'Running') {
        if ($Script:IsDC) { Write-Finding -Severity 'High' -Title 'Print Spooler is running on a domain controller' -Detail 'Enables PrinterBug coercion and PrintNightmare-class attacks; disable it' }
        elseif ($Script:IsServer) { Write-Finding -Severity 'Medium' -Title 'Print Spooler is running on a server' -Detail 'Disable unless this is a print server' }
        else { Write-Finding -Severity 'Info' -Title 'Print Spooler is running' }
        $pnp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
        if ((Get-RegValue $pnp 'NoWarningNoElevationOnInstall') -eq 1 -or (Get-RegValue $pnp 'RestrictDriverInstallationToAdministrators') -eq 0) {
            Write-Finding -Severity 'Critical' -Title 'Point and Print allows driver installation without elevation' -Detail 'PrintNightmare (CVE-2021-34527) local privilege escalation'
        }
    }
    elseif ($spooler) { Write-Finding -Severity 'Pass' -Title "Print Spooler is $($spooler.Status)" }
}

#===============================================================================
# PHASE 5: WINDOWS FIREWALL
#===============================================================================
function Invoke-Phase5-Firewall {
    Write-Banner 'PHASE 5: WINDOWS FIREWALL'

    Write-Section '5.1 Firewall Profiles'
    try {
        foreach ($fwProfile in (Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) {
            if (-not $fwProfile.Enabled) {
                Write-Finding -Severity 'High' -Title "$($fwProfile.Name) firewall profile is disabled"
                continue
            }
            if ($fwProfile.DefaultInboundAction -eq 'Allow') {
                Write-Finding -Severity 'High' -Title "$($fwProfile.Name) profile allows inbound traffic by default"
            }
            else {
                Write-Finding -Severity 'Pass' -Title "$($fwProfile.Name) profile enabled (inbound: $($fwProfile.DefaultInboundAction), outbound: $($fwProfile.DefaultOutboundAction))"
            }
            if ($fwProfile.LogBlocked -ne 'True') { Write-Finding -Severity 'Low' -Title "$($fwProfile.Name) profile does not log dropped packets" }
        }
    }
    catch {
        $state = (& netsh.exe advfirewall show allprofiles state 2>$null) -join "`n"
        Write-Finding -Severity 'Info' -Title 'Firewall state (netsh):'
        Write-Evidence $state
        if ($state -match 'State\s+OFF') { Write-Finding -Severity 'High' -Title 'One or more firewall profiles are disabled' }
    }

    Write-Section '5.2 Inbound Allow Rules'
    try {
        $rules = @(Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -PolicyStore ActiveStore -ErrorAction Stop)
        $addr = @{}; foreach ($f in (Get-NetFirewallAddressFilter -PolicyStore ActiveStore -ErrorAction SilentlyContinue)) { $addr[$f.InstanceID] = $f }
        $ports = @{}; foreach ($f in (Get-NetFirewallPortFilter -PolicyStore ActiveStore -ErrorAction SilentlyContinue)) { $ports[$f.InstanceID] = $f }
        Write-Finding -Severity 'Info' -Title "Enabled inbound allow rules: $($rules.Count)"

        $anySource = @(); $sensitive = @()
        $sensitivePorts = @{ '21' = 'FTP'; '22' = 'SSH'; '23' = 'Telnet'; '135' = 'RPC'; '139' = 'NetBIOS'; '445' = 'SMB'; '1433' = 'MSSQL'; '3306' = 'MySQL'; '3389' = 'RDP'; '5900' = 'VNC'; '5985' = 'WinRM'; '5986' = 'WinRM-HTTPS' }
        foreach ($r in $rules) {
            $a = $addr[$r.Name]; $p = $ports[$r.Name]
            if (-not $a -or @($a.RemoteAddress) -notcontains 'Any') { continue }
            $anySource += $r
            if ($p) {
                foreach ($lp in @($p.LocalPort)) {
                    if ($sensitivePorts.ContainsKey([string]$lp)) { $sensitive += "$($sensitivePorts[[string]$lp]) ($lp/$($p.Protocol)) - $($r.DisplayName) [$($r.Profile)]" }
                }
            }
        }
        if ($anySource.Count -gt 0) {
            Write-Finding -Severity 'Low' -Title "Inbound allow rules with no source restriction: $($anySource.Count)"
            Write-Evidence (($anySource | Select-Object -First 25 | ForEach-Object { "$($_.DisplayName) [$($_.Profile)]" }) -join "`n")
        }
        if ($sensitive.Count -gt 0) {
            $sev = 'Medium'; if ($sensitive -match '^(RDP|SMB|Telnet|VNC)') { $sev = 'High' }
            Write-Finding -Severity $sev -Title 'Management or file-sharing ports open to any source address' -Detail 'Restrict remote addresses to management networks'
            Write-Evidence (($sensitive | Select-Object -Unique) -join "`n")
        }
    }
    catch {
        Write-Finding -Severity 'Check' -Title 'Could not enumerate firewall rules'
    }

    Write-Section '5.3 Listening Ports'
    try {
        $procs = @{}; foreach ($pr in (Get-Process -ErrorAction SilentlyContinue)) { $procs[$pr.Id] = $pr.ProcessName }
        $listen = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Sort-Object LocalPort -Unique)
        Write-Finding -Severity 'Info' -Title "Listening TCP ports: $($listen.Count)"
        Write-Evidence (($listen | ForEach-Object { '{0,-40} {1,6}  {2}' -f $_.LocalAddress, $_.LocalPort, $procs[[int]$_.OwningProcess] }) -join "`n")
    }
    catch {
        Write-Evidence ((& netstat.exe -ano 2>$null | Select-String 'LISTENING') -join "`n") 60
    }
}

#===============================================================================
# PHASE 6: ANTIVIRUS AND ENDPOINT PROTECTION
#===============================================================================
function Invoke-Phase6-AntiVirus {
    Write-Banner 'PHASE 6: ANTIVIRUS AND ENDPOINT PROTECTION'

    Write-Section '6.1 Registered AV Products'
    try {
        $av = @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop)
        if ($av.Count -gt 0) {
            Write-Finding -Severity 'Info' -Title "Registered AV products: $($av.Count)"
            Write-Evidence (($av | ForEach-Object { $_.displayName }) -join "`n")
            $Script:ThirdPartyAV = @($av | Where-Object { $_.displayName -notmatch 'Windows Defender|Microsoft Defender' } | ForEach-Object { $_.displayName })
        }
    }
    catch {
        Write-Finding -Severity 'Info' -Title 'Security Center is not available (normal on servers)'
    }

    Write-Section '6.2 EDR and Security Agents'
    $agents = [ordered]@{
        'Microsoft Defender for Endpoint' = @('MsSense', 'SenseIR', 'SenseCncProxy', 'SenseNdr')
        'CrowdStrike Falcon'              = @('CSFalconService', 'CSFalconContainer')
        'SentinelOne'                     = @('SentinelAgent', 'SentinelServiceHost', 'SentinelStaticEngine')
        'VMware Carbon Black'             = @('RepMgr', 'CbDefense', 'cb', 'RepUtils')
        'Cylance'                         = @('CylanceSvc')
        'Symantec / Broadcom'             = @('ccSvcHst', 'SepMasterService', 'smc')
        'Trellix / McAfee'                = @('mfemms', 'mfefire', 'masvc', 'macmnsvc', 'xagt')
        'Sophos'                          = @('SophosHealth', 'SophosFileScanner', 'SSPService', 'SophosNtpService', 'SEDService')
        'ESET'                            = @('ekrn')
        'Kaspersky'                       = @('avp')
        'Bitdefender'                     = @('bdagent', 'EPSecurityService', 'bdservicehost')
        'Palo Alto Cortex XDR'            = @('cyserver', 'cytray', 'tlaworker')
        'Trend Micro'                     = @('PccNTMon', 'TmListen', 'ntrtscan', 'coreServiceShell')
        'Elastic Endpoint'                = @('elastic-endpoint', 'elastic-agent')
        'Sysmon'                          = @('Sysmon', 'Sysmon64')
        'Wazuh / OSSEC'                   = @('wazuh-agent', 'ossec-agent')
    }
    $running = @{}; foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) { $running[$p.ProcessName.ToLower()] = $true }
    $found = @()
    foreach ($name in $agents.Keys) {
        foreach ($proc in $agents[$name]) { if ($running.ContainsKey($proc.ToLower())) { $found += $name; break } }
    }
    $Script:SysmonPresent = $found -contains 'Sysmon'
    $edr = @($found | Where-Object { $_ -ne 'Sysmon' })
    if ($edr.Count -gt 0) {
        Write-Finding -Severity 'Pass' -Title "Security agents running: $($edr -join ', ')"
    }
    else {
        Write-Finding -Severity 'Medium' -Title 'No EDR agent detected' -Detail 'Only built-in Defender Antivirus (if enabled) protects this host'
    }

    Write-Section '6.3 Microsoft Defender Antivirus'
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $thirdParty = $Script:ThirdPartyAV.Count -gt 0
        if ($mp.AMRunningMode) { Write-Finding -Severity 'Info' -Title "Defender running mode: $($mp.AMRunningMode)" }

        if ($mp.AntivirusEnabled) { Write-Finding -Severity 'Pass' -Title 'Defender Antivirus is enabled' }
        elseif ($thirdParty) { Write-Finding -Severity 'Info' -Title "Defender Antivirus is disabled (third-party AV registered: $($Script:ThirdPartyAV -join ', '))" }
        else { Write-Finding -Severity 'High' -Title 'Defender Antivirus is disabled and no other AV is registered' }

        if ($mp.RealTimeProtectionEnabled) { Write-Finding -Severity 'Pass' -Title 'Real-time protection is enabled' }
        elseif (-not $thirdParty) { Write-Finding -Severity 'Critical' -Title 'Real-time protection is disabled' -Detail 'Malware is not blocked on access' }

        if ($mp.AntivirusEnabled) {
            if (-not $mp.BehaviorMonitorEnabled) { Write-Finding -Severity 'Medium' -Title 'Behaviour monitoring is disabled' }
            if ($mp.AntivirusSignatureAge -gt 7) { Write-Finding -Severity 'Medium' -Title "Antivirus signatures are $($mp.AntivirusSignatureAge) days old" }
            else { Write-Finding -Severity 'Pass' -Title "Antivirus signatures are current ($($mp.AntivirusSignatureAge) day(s) old)" }
            if ($mp.IsTamperProtected) { Write-Finding -Severity 'Pass' -Title 'Tamper Protection is enabled' }
            else { Write-Finding -Severity 'Medium' -Title 'Tamper Protection is not enabled' -Detail 'Local administrators (and malware running as admin) can disable Defender' }
        }
    }
    catch {
        Write-Finding -Severity 'Check' -Title 'Could not retrieve Defender status (Defender may be removed or replaced)'
    }

    try {
        $pref = Get-MpPreference -ErrorAction Stop
        if ($pref.MAPSReporting -eq 0) { Write-Finding -Severity 'Low' -Title 'Defender cloud-delivered protection (MAPS) is disabled' }
        if ($pref.PUAProtection -eq 0) { Write-Finding -Severity 'Low' -Title 'Defender potentially unwanted application (PUA) blocking is disabled' }
        $asr = @($pref.AttackSurfaceReductionRules_Ids)
        $asrActions = @($pref.AttackSurfaceReductionRules_Actions)
        $blocking = @($asrActions | Where-Object { $_ -eq 1 }).Count
        if ($asr.Count -eq 0 -or -not $asr[0]) { Write-Finding -Severity 'Low' -Title 'No Attack Surface Reduction (ASR) rules configured' }
        else { Write-Finding -Severity 'Info' -Title "ASR rules configured: $($asr.Count) ($blocking in block mode)" }

        $exclusions = @()
        foreach ($e in @($pref.ExclusionPath)) { if ($e -and $e -notmatch '^N/A') { $exclusions += "Path: $e" } }
        foreach ($e in @($pref.ExclusionProcess)) { if ($e -and $e -notmatch '^N/A') { $exclusions += "Process: $e" } }
        foreach ($e in @($pref.ExclusionExtension)) { if ($e -and $e -notmatch '^N/A') { $exclusions += "Extension: $e" } }
        if ($exclusions.Count -gt 0) {
            $broad = @($exclusions | Where-Object { $_ -match '^Path: [A-Za-z]:\\?$|\\Users\\?$|\\Temp\\?$|%TEMP%|AppData|\\Downloads|\\ProgramData\\?$|^Extension: \.?(exe|dll|ps1|bat|cmd|vbs|js|hta|scr)$|^Process: .*(powershell|cmd|wscript|cscript|mshta|rundll32)' })
            if ($broad.Count -gt 0) {
                Write-Finding -Severity 'High' -Title 'Defender has broad exclusions that malware can abuse'
                Write-Evidence ($broad -join "`n")
            }
            else {
                Write-Finding -Severity 'Info' -Title "Defender exclusions configured: $($exclusions.Count)"
                Write-Evidence ($exclusions -join "`n") 25
            }
        }
        elseif ($Script:IsAdmin) { Write-Finding -Severity 'Pass' -Title 'No Defender exclusions configured' }
    }
    catch { }
}

#===============================================================================
# PHASE 7: AUDIT AND LOGGING
#===============================================================================
function Invoke-Phase7-AuditLogging {
    Write-Banner 'PHASE 7: AUDIT POLICY AND LOGGING'

    Write-Section '7.1 Advanced Audit Policy'
    # Subcategory GUIDs keep this independent of the OS display language.
    # Required: 1 = Success, 2 = Failure, 3 = both.
    $required = [ordered]@{
        '{0CCE923F-69AE-11D9-BED3-505054503030}' = @('Credential Validation', 3)
        '{0CCE9215-69AE-11D9-BED3-505054503030}' = @('Logon', 3)
        '{0CCE9216-69AE-11D9-BED3-505054503030}' = @('Logoff', 1)
        '{0CCE9217-69AE-11D9-BED3-505054503030}' = @('Account Lockout', 2)
        '{0CCE921B-69AE-11D9-BED3-505054503030}' = @('Special Logon', 1)
        '{0CCE9235-69AE-11D9-BED3-505054503030}' = @('User Account Management', 3)
        '{0CCE9237-69AE-11D9-BED3-505054503030}' = @('Security Group Management', 1)
        '{0CCE922B-69AE-11D9-BED3-505054503030}' = @('Process Creation', 1)
        '{0CCE922F-69AE-11D9-BED3-505054503030}' = @('Audit Policy Change', 1)
        '{0CCE9230-69AE-11D9-BED3-505054503030}' = @('Authentication Policy Change', 1)
        '{0CCE9228-69AE-11D9-BED3-505054503030}' = @('Sensitive Privilege Use', 3)
        '{0CCE9211-69AE-11D9-BED3-505054503030}' = @('Security System Extension', 1)
    }
    if ($Script:IsAdmin) {
        $tmp = Join-Path $env:TEMP ("auditpol-{0}.csv" -f $PID)
        try {
            & auditpol.exe /backup /file:$tmp | Out-Null
            $current = @{}
            foreach ($row in (Import-Csv -LiteralPath $tmp -ErrorAction Stop)) {
                if ($row.'Subcategory GUID') { $current[$row.'Subcategory GUID'.ToUpper()] = [int]$row.'Setting Value' }
            }
            $missing = @()
            foreach ($guid in $required.Keys) {
                $have = 0; if ($current.ContainsKey($guid)) { $have = $current[$guid] }
                $need = $required[$guid][1]
                if (($have -band $need) -ne $need) {
                    $label = @{ 0 = 'No Auditing'; 1 = 'Success'; 2 = 'Failure'; 3 = 'Success and Failure' }
                    $missing += "$($required[$guid][0]): $($label[$have]) (expected $($label[$need]))"
                }
            }
            if ($missing.Count -gt 0) {
                Write-Finding -Severity 'Medium' -Title "Audit subcategories below recommended settings: $($missing.Count)"
                Write-Evidence ($missing -join "`n")
            }
            else { Write-Finding -Severity 'Pass' -Title 'Key audit subcategories meet recommended settings' }
        }
        catch { Write-Finding -Severity 'Check' -Title 'Could not read the audit policy' }
        finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    }
    else {
        Write-Finding -Severity 'Check' -Title 'Audit policy can only be read as Administrator'
    }

    $cmdLine = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled'
    if ($cmdLine -eq 1) { Write-Finding -Severity 'Pass' -Title 'Command line is included in process creation events (4688)' }
    else { Write-Finding -Severity 'Medium' -Title 'Command line is not included in process creation events' -Detail 'Limits visibility of attacker activity' }

    Write-Section '7.2 Event Log Sizes'
    $minSize = @{ 'Security' = 196608KB; 'System' = 32768KB; 'Application' = 32768KB; 'Microsoft-Windows-PowerShell/Operational' = 32768KB }
    foreach ($logName in $minSize.Keys) {
        try {
            $log = Get-WinEvent -ListLog $logName -ErrorAction Stop
            $mb = [math]::Round($log.MaximumSizeInBytes / 1MB, 1)
            if ($log.MaximumSizeInBytes -lt $minSize[$logName]) {
                Write-Finding -Severity 'Low' -Title "$logName log maximum size is $mb MB" -Detail ('CIS recommends at least {0} MB' -f ($minSize[$logName] / 1MB))
            }
            else {
                Write-Finding -Severity 'Pass' -Title "$logName log maximum size: $mb MB ($($log.RecordCount) records)"
            }
        }
        catch { }
    }

    Write-Section '7.3 PowerShell Logging'
    $psPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
    if ((Get-RegValue "$psPol\ScriptBlockLogging" 'EnableScriptBlockLogging') -eq 1) { Write-Finding -Severity 'Pass' -Title 'PowerShell Script Block Logging is enabled' }
    else { Write-Finding -Severity 'High' -Title 'PowerShell Script Block Logging is not enabled' -Detail 'Malicious PowerShell (including deobfuscated content) is not recorded' }
    if ((Get-RegValue "$psPol\ModuleLogging" 'EnableModuleLogging') -eq 1) { Write-Finding -Severity 'Pass' -Title 'PowerShell Module Logging is enabled' }
    else { Write-Finding -Severity 'Medium' -Title 'PowerShell Module Logging is not enabled' }
    if ((Get-RegValue "$psPol\Transcription" 'EnableTranscripting') -eq 1) { Write-Finding -Severity 'Pass' -Title 'PowerShell Transcription is enabled' }
    else { Write-Finding -Severity 'Low' -Title 'PowerShell Transcription is not enabled' }

    $psv2 = $null
    try {
        $psv2 = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -ErrorAction Stop
        if (-not $psv2) { $psv2 = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2 -ErrorAction Stop }
    }
    catch {
        try { $f = Get-WindowsFeature PowerShell-V2 -ErrorAction Stop; if ($f.Installed) { $psv2 = [PSCustomObject]@{ State = 'Enabled' } } } catch { }
    }
    if ($psv2 -and $psv2.State -eq 'Enabled') { Write-Finding -Severity 'Medium' -Title 'PowerShell v2 engine is installed' -Detail 'powershell -version 2 bypasses script block logging and AMSI' }
    elseif ($psv2) { Write-Finding -Severity 'Pass' -Title 'PowerShell v2 engine is not installed' }

    Write-Section '7.4 Telemetry and Log Forwarding'
    if ($Script:SysmonPresent) { Write-Finding -Severity 'Pass' -Title 'Sysmon is running' }
    else { Write-Finding -Severity 'Low' -Title 'Sysmon is not installed' -Detail 'Consider Sysmon for process, network and image-load telemetry' }

    $forwarders = @()
    $wef = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager' -ErrorAction SilentlyContinue
    if ($wef) { $forwarders += 'Windows Event Forwarding subscription' }
    $names = @{ 'splunkd' = 'Splunk UF'; 'winlogbeat' = 'Winlogbeat'; 'elastic-agent' = 'Elastic Agent'; 'nxlog' = 'NXLog'; 'HealthService' = 'Microsoft Monitoring Agent'; 'AMAExtHealthMonitor' = 'Azure Monitor Agent'; 'MonAgentCore' = 'Azure Monitor Agent'; 'wazuh-agent' = 'Wazuh'; 'fluent-bit' = 'Fluent Bit'; 'otelcol-contrib' = 'OpenTelemetry Collector'; 'datadog-agent' = 'Datadog Agent'; 'MsSense' = 'Defender for Endpoint' }
    foreach ($n in $names.Keys) { if (Get-Process -Name $n -ErrorAction SilentlyContinue) { $forwarders += $names[$n] } }
    if ($forwarders.Count -gt 0) { Write-Finding -Severity 'Pass' -Title "Logs or telemetry leave the host via: $(($forwarders | Select-Object -Unique) -join ', ')" }
    else { Write-Finding -Severity 'Medium' -Title 'No event log forwarding or SIEM agent detected' -Detail 'Local logs can be cleared by an attacker' }
}

#===============================================================================
# PHASE 8: PRIVILEGE ESCALATION
#===============================================================================
function Invoke-Phase8-PrivilegeEscalation {
    Write-Banner 'PHASE 8: PRIVILEGE ESCALATION ANALYSIS'

    Write-Section '8.1 Current User Context'
    Write-Finding -Severity 'Info' -Title "Current user: $env:USERDOMAIN\$env:USERNAME (Administrator: $($Script:IsAdmin))"
    $privs = (& whoami.exe /priv 2>$null) -join "`n"
    if ($Script:IsAdmin) {
        Write-Finding -Severity 'Info' -Title 'Running elevated: token privilege checks reflect an administrator token'
    }
    else {
        $dangerous = [ordered]@{
            'SeImpersonatePrivilege'        = @('High', 'Potato-family attacks give SYSTEM')
            'SeAssignPrimaryTokenPrivilege' = @('High', 'Token manipulation to SYSTEM')
            'SeDebugPrivilege'              = @('High', 'Can open any process, including LSASS')
            'SeBackupPrivilege'             = @('High', 'Can read any file, including SAM/SYSTEM hives')
            'SeRestorePrivilege'            = @('High', 'Can write any file')
            'SeTakeOwnershipPrivilege'      = @('High', 'Can take ownership of any object')
            'SeLoadDriverPrivilege'         = @('High', 'Can load a vulnerable kernel driver')
            'SeManageVolumePrivilege'       = @('Medium', 'Can gain full control of the system volume')
        }
        $hit = $false
        foreach ($p in $dangerous.Keys) {
            if ($privs -match $p) { Write-Finding -Severity $dangerous[$p][0] -Title "$p is assigned to the current user" -Detail $dangerous[$p][1]; $hit = $true }
        }
        if (-not $hit) { Write-Finding -Severity 'Pass' -Title 'No dangerous privileges assigned to the current user' }
    }

    Write-Section '8.2 AlwaysInstallElevated'
    $hklm = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
    $users = @()
    foreach ($hive in (Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
        if ((Get-RegValue "Registry::HKEY_USERS\$($hive.PSChildName)\SOFTWARE\Policies\Microsoft\Windows\Installer" 'AlwaysInstallElevated') -eq 1) { $users += $hive.PSChildName }
    }
    if ((Get-RegValue 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated') -eq 1) { $users += 'current user' }
    if ($hklm -eq 1 -and $users.Count -gt 0) {
        Write-Finding -Severity 'Critical' -Title 'AlwaysInstallElevated is enabled (HKLM and HKCU)' -Detail 'Any affected user can install an MSI as SYSTEM'
        Write-Evidence (($users | Select-Object -Unique) -join "`n")
    }
    elseif ($hklm -eq 1 -or $users.Count -gt 0) {
        Write-Finding -Severity 'Medium' -Title 'AlwaysInstallElevated is partially configured' -Detail "HKLM = $hklm; user hives: $(($users | Select-Object -Unique) -join ', ')"
    }
    else { Write-Finding -Severity 'Pass' -Title 'AlwaysInstallElevated is not enabled' }

    $services = @()
    try { $services = @(Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.PathName }) } catch { }

    Write-Section '8.3 Unquoted Service Paths'
    $unquoted = @()
    foreach ($svc in $services) {
        $raw = $svc.PathName.Trim()
        if ($raw.StartsWith('"') -or $svc.StartMode -eq 'Disabled') { continue }
        $exe = Get-ExecutablePath $raw
        if (-not $exe -or $exe -notmatch ' ' -or $exe -match '^[A-Za-z]:\\Windows\\') { continue }
        # Each space-separated prefix is a candidate binary location.
        $writable = @()
        $parts = $exe -split ' '
        for ($i = 1; $i -lt $parts.Count; $i++) {
            $candidate = ($parts[0..($i - 1)] -join ' ')
            $dir = Split-Path $candidate -Parent
            if ($dir -and (Get-WeakWriteAccess $dir).Count -gt 0) { $writable += $dir }
        }
        $unquoted += [PSCustomObject]@{ Name = $svc.Name; Path = $raw; RunsAs = $svc.StartName; Writable = ($writable | Select-Object -Unique) -join ', ' }
    }
    if ($unquoted.Count -gt 0) {
        $exploitable = @($unquoted | Where-Object { $_.Writable })
        if ($exploitable.Count -gt 0) {
            Write-Finding -Severity 'High' -Title "Exploitable unquoted service paths: $($exploitable.Count)" -Detail 'A low-privileged user can write a binary to an intermediate path'
            Write-Evidence (($exploitable | ForEach-Object { "$($_.Name) [$($_.RunsAs)]: $($_.Path) -> writable: $($_.Writable)" }) -join "`n")
        }
        $rest = @($unquoted | Where-Object { -not $_.Writable })
        if ($rest.Count -gt 0) {
            Write-Finding -Severity 'Low' -Title "Unquoted service paths (no writable intermediate folder found): $($rest.Count)"
            Write-Evidence (($rest | ForEach-Object { "$($_.Name) [$($_.RunsAs)]: $($_.Path)" }) -join "`n")
        }
    }
    else { Write-Finding -Severity 'Pass' -Title 'No unquoted service paths' }

    Write-Section '8.4 Service Binary, Folder and Configuration Permissions'
    $weakBins = @(); $weakDirs = @(); $weakSvc = @()
    foreach ($svc in $services) {
        $exe = Get-ExecutablePath $svc.PathName
        if ($exe -and (Test-Path -LiteralPath $exe -PathType Leaf -ErrorAction SilentlyContinue)) {
            $w = Get-WeakWriteAccess $exe
            if ($w.Count -gt 0) { $weakBins += "$($svc.Name) [$($svc.StartName)]: $exe -> $($w -join ', ')" }
            $dir = Split-Path $exe -Parent
            if ($dir -notmatch '^[A-Za-z]:\\Windows\\') {
                $w = Get-WeakWriteAccess $dir
                if ($w.Count -gt 0) { $weakDirs += "$($svc.Name) [$($svc.StartName)]: $dir -> $($w -join ', ')" }
            }
        }
        $sddl = (& sc.exe sdshow $svc.Name 2>$null) -join ''
        foreach ($m in [regex]::Matches($sddl, '\(A;[^;]*;([^;]*);[^;]*;[^;]*;([^)]+)\)')) {
            $rights = $m.Groups[1].Value; $who = $m.Groups[2].Value
            if ($who -in @('WD', 'AU', 'BU', 'IU', 'AN', 'S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-4') -and $rights -match 'DC|WD|WO|GA|GW') {
                $weakSvc += "$($svc.Name) [$($svc.StartName)]: $who has $rights"
            }
        }
    }
    if ($weakBins.Count -gt 0) {
        Write-Finding -Severity 'Critical' -Title "Service binaries writable by low-privileged users: $($weakBins.Count)" -Detail 'Replace the binary and restart the service to run as its account'
        Write-Evidence ($weakBins -join "`n") 20
    }
    if ($weakSvc.Count -gt 0) {
        Write-Finding -Severity 'Critical' -Title "Services whose configuration can be changed by low-privileged users: $($weakSvc.Count)" -Detail 'sc config <svc> binPath= ... runs arbitrary commands as the service account'
        Write-Evidence ($weakSvc -join "`n") 20
    }
    if ($weakDirs.Count -gt 0) {
        Write-Finding -Severity 'High' -Title "Service folders writable by low-privileged users: $($weakDirs.Count)" -Detail 'Allows DLL planting in the service directory'
        Write-Evidence ($weakDirs -join "`n") 20
    }
    if ($weakBins.Count + $weakDirs.Count + $weakSvc.Count -eq 0) {
        Write-Finding -Severity 'Pass' -Title "No weak service permissions found ($($services.Count) services checked)"
    }

    Write-Section '8.5 Scheduled Tasks'
    try {
        $tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.State -ne 'Disabled' })
        $privileged = @($tasks | Where-Object { $_.Principal.UserId -match 'SYSTEM|LOCAL SERVICE|NETWORK SERVICE|^S-1-5-(18|19|20)$' -or $_.Principal.RunLevel -eq 'Highest' })
        Write-Finding -Severity 'Info' -Title "Enabled scheduled tasks: $($tasks.Count) ($($privileged.Count) run privileged)"
        $weak = @()
        foreach ($task in $privileged) {
            foreach ($action in @($task.Actions)) {
                if (-not $action.Execute) { continue }
                $exe = Get-ExecutablePath ('"{0}"' -f ($action.Execute.Trim('"')))
                if ($exe -and (Test-Path -LiteralPath $exe -ErrorAction SilentlyContinue)) {
                    $w = Get-WeakWriteAccess $exe
                    if ($w.Count -gt 0) { $weak += "$($task.TaskPath)$($task.TaskName): $exe -> $($w -join ', ')" }
                    if ($action.Arguments -match '([A-Za-z]:\\[^"]+?\.(ps1|bat|cmd|vbs|js))') {
                        $script = [Environment]::ExpandEnvironmentVariables($Matches[1])
                        if (Test-Path -LiteralPath $script) {
                            $w = Get-WeakWriteAccess $script
                            if ($w.Count -gt 0) { $weak += "$($task.TaskPath)$($task.TaskName): $script -> $($w -join ', ')" }
                        }
                    }
                }
            }
        }
        if ($weak.Count -gt 0) {
            Write-Finding -Severity 'Critical' -Title 'Privileged scheduled tasks run files writable by low-privileged users'
            Write-Evidence ($weak -join "`n") 20
        }
        else { Write-Finding -Severity 'Pass' -Title 'No privileged scheduled tasks with writable binaries or scripts' }
    }
    catch {
        Write-Finding -Severity 'Check' -Title 'Could not enumerate scheduled tasks'
    }

    Write-Section '8.6 Writable PATH Directories and Autoruns'
    $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $weakPath = @()
    foreach ($dir in ($machinePath -split ';' | Where-Object { $_ } | Select-Object -Unique)) {
        $d = [Environment]::ExpandEnvironmentVariables($dir)
        if (Test-Path -LiteralPath $d -PathType Container) {
            $w = Get-WeakWriteAccess $d
            if ($w.Count -gt 0) { $weakPath += "$d -> $($w -join ', ')" }
        }
    }
    if ($weakPath.Count -gt 0) {
        Write-Finding -Severity 'High' -Title 'System PATH contains directories writable by low-privileged users' -Detail 'DLL search-order hijacking of privileged processes'
        Write-Evidence ($weakPath -join "`n")
    }
    else { Write-Finding -Severity 'Pass' -Title 'System PATH directories are not writable by low-privileged users' }

    $runKeys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce')
    $weakRun = @()
    foreach ($k in $runKeys) {
        $props = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
        if (-not $props) { continue }
        foreach ($p in $props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }) {
            $exe = Get-ExecutablePath ([string]$p.Value)
            if ($exe -and (Test-Path -LiteralPath $exe -ErrorAction SilentlyContinue)) {
                $w = Get-WeakWriteAccess $exe
                if ($w.Count -gt 0) { $weakRun += "$($p.Name): $exe -> $($w -join ', ')" }
            }
        }
    }
    if ($weakRun.Count -gt 0) {
        Write-Finding -Severity 'High' -Title 'Machine-wide autorun binaries writable by low-privileged users' -Detail 'Code runs in the context of every user who logs on, including administrators'
        Write-Evidence ($weakRun -join "`n")
    }
    else { Write-Finding -Severity 'Pass' -Title 'Machine-wide Run key binaries are not writable by low-privileged users' }

    Write-Section '8.7 Stored Credentials (Credential Manager)'
    $targets = @(& cmdkey.exe /list 2>$null | Where-Object { $_ -match 'target=' })
    if ($targets.Count -gt 0) {
        Write-Finding -Severity 'Medium' -Title "Saved credentials in Credential Manager for the current user: $($targets.Count)" -Detail 'Usable via runas /savecred or extracted with DPAPI tooling'
        Write-Evidence (($targets | ForEach-Object { $_.Trim() }) -join "`n")
    }
    else { Write-Finding -Severity 'Pass' -Title 'No saved credentials in Credential Manager for the current user' }
}

#===============================================================================
# PHASE 9: CREDENTIAL EXPOSURE
#===============================================================================
function Invoke-Phase9-CredentialExposure {
    Write-Banner 'PHASE 9: CREDENTIAL EXPOSURE ANALYSIS'

    Write-Section '9.1 Unattend and Sysprep Files'
    $paths = @('C:\Unattend.xml', 'C:\Autounattend.xml', "$env:SystemRoot\Panther\Unattend.xml", "$env:SystemRoot\Panther\Unattend\Unattend.xml",
        "$env:SystemRoot\Panther\Autounattend.xml", "$env:SystemRoot\System32\sysprep\Unattend.xml", "$env:SystemRoot\System32\sysprep\Panther\Unattend.xml",
        "$env:SystemRoot\System32\sysprep\sysprep.xml", "$env:SystemRoot\System32\sysprep.inf", "$env:SystemRoot\sysprep.inf")
    $found = @()
    foreach ($p in $paths) {
        if (-not (Test-Path -LiteralPath $p)) { continue }
        $found += $p
        $content = Get-Content -LiteralPath $p -Raw -ErrorAction SilentlyContinue
        if ($content -match '<(Password|AdministratorPassword)>\s*<Value>(?!\s*\*SENSITIVE\*DATA\*DELETED\*)[^<]+</Value>' -or $content -match '(?im)^\s*AdminPassword\s*=\s*\S+') {
            Write-Finding -Severity 'Critical' -Title "Unattend file contains a password: $p" -Detail 'Values are base64 or plaintext and trivially recovered'
        }
    }
    if ($found.Count -gt 0) {
        Write-Finding -Severity 'Medium' -Title "Unattend/Sysprep files present: $($found.Count)" -Detail 'Remove after deployment'
        Write-Evidence ($found -join "`n")
    }
    else { Write-Finding -Severity 'Pass' -Title 'No unattend/sysprep files in common locations' }

    Write-Section '9.2 Registry Hive Exposure (HiveNightmare)'
    $sam = "$env:SystemRoot\System32\config\SAM"
    try {
        $acl = Get-Acl -LiteralPath $sam -ErrorAction Stop
        $usersRead = $acl.Access | Where-Object {
            $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights.value__ -band 1) -and
            ($(try { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { '' }) -eq 'S-1-5-32-545')
        }
        if ($usersRead) {
            $shadows = @(Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue)
            if ($shadows.Count -gt 0) { Write-Finding -Severity 'Critical' -Title 'SAM hive is readable by BUILTIN\Users and shadow copies exist (CVE-2021-36934)' -Detail 'Any user can extract local password hashes from a shadow copy' }
            else { Write-Finding -Severity 'High' -Title 'SAM hive is readable by BUILTIN\Users (CVE-2021-36934)' -Detail 'Exploitable as soon as a shadow copy / restore point is created; fix ACLs and delete old shadows' }
        }
        else { Write-Finding -Severity 'Pass' -Title 'SAM hive is not readable by BUILTIN\Users' }
    }
    catch { Write-Finding -Severity 'Check' -Title 'Could not read SAM hive permissions' }
    if (-not $Script:IsAdmin) {
        foreach ($bk in @("$env:SystemRoot\repair\SAM", "$env:SystemRoot\System32\config\RegBack\SAM")) {
            if (-not (Test-Path -LiteralPath $bk)) { continue }
            try {
                $stream = [System.IO.File]::OpenRead($bk)
                $size = $stream.Length
                $stream.Close()
                if ($size -gt 0) { Write-Finding -Severity 'Critical' -Title "Backup SAM hive is readable by the current user: $bk" }
            }
            catch { }
        }
    }

    Write-Section '9.3 PowerShell History'
    $history = @(Get-ChildItem 'C:\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt' -ErrorAction SilentlyContinue)
    if ($history.Count -gt 0) {
        Write-Finding -Severity 'Info' -Title "PowerShell history files readable: $($history.Count)"
        $hits = @()
        foreach ($h in $history) {
            $lines = Select-String -LiteralPath $h.FullName -Pattern 'password|passwd|credential|secret|token|apikey|api_key|ConvertTo-SecureString.*-AsPlainText|net user .* /add|-Password\s' -ErrorAction SilentlyContinue | Select-Object -First 8
            foreach ($l in $lines) { $hits += '{0}: {1}' -f $h.FullName, ($l.Line.Substring(0, [Math]::Min(180, $l.Line.Length))) }
        }
        if ($hits.Count -gt 0) {
            Write-Finding -Severity 'High' -Title 'Possible credentials in PowerShell history' -Detail 'Rotate the credentials and clear the history'
            Write-Evidence ($hits -join "`n") 30
        }
        else { Write-Finding -Severity 'Pass' -Title 'No obvious credentials in PowerShell history' }
    }
    else { Write-Finding -Severity 'Info' -Title 'No readable PowerShell history files' }

    Write-Section '9.4 Credential Files in User Profiles'
    $patterns = @('.aws\credentials', '.azure\accessTokens.json', '.azure\msal_token_cache.json', '.kube\config', '.docker\config.json', '.git-credentials',
        '.ssh\id_rsa', '.ssh\id_ed25519', '.ssh\id_ecdsa', '.ssh\id_dsa', 'AppData\Roaming\FileZilla\sitemanager.xml', 'AppData\Roaming\FileZilla\recentservers.xml',
        'AppData\Local\Microsoft\Remote Desktop Connection Manager\RDCMan.settings', 'AppData\Roaming\gcloud\credentials.db', 'AppData\Roaming\gcloud\application_default_credentials.json')
    $credFiles = @()
    foreach ($userDir in (Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue)) {
        foreach ($p in $patterns) {
            $full = Join-Path $userDir.FullName $p
            if (Test-Path -LiteralPath $full -PathType Leaf -ErrorAction SilentlyContinue) { $credFiles += $full }
        }
    }
    $winscp = @()
    foreach ($hive in (Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
        $sessions = Get-ChildItem "Registry::HKEY_USERS\$($hive.PSChildName)\Software\Martin Prikryl\WinSCP 2\Sessions" -ErrorAction SilentlyContinue
        foreach ($s in $sessions) { if ((Get-ItemProperty $s.PSPath -ErrorAction SilentlyContinue).Password) { $winscp += "WinSCP saved password: $($hive.PSChildName)\$($s.PSChildName)" } }
    }
    if ($credFiles.Count + $winscp.Count -gt 0) {
        Write-Finding -Severity 'High' -Title "Stored credential files found: $($credFiles.Count + $winscp.Count)" -Detail 'Cloud keys, SSH keys and saved client passwords; confirm need and rotate'
        Write-Evidence (($credFiles + $winscp) -join "`n") 40
    }
    else { Write-Finding -Severity 'Pass' -Title 'No common credential files found in readable user profiles' }
    $vaults = @(Get-ChildItem 'C:\Users\*\*.kdbx', 'C:\Users\*\Documents\*.kdbx', 'C:\Users\*\Desktop\*.kdbx' -ErrorAction SilentlyContinue)
    if ($vaults.Count -gt 0) {
        Write-Finding -Severity 'Info' -Title "KeePass databases found: $($vaults.Count)"
        Write-Evidence (($vaults | ForEach-Object { $_.FullName }) -join "`n")
    }

    Write-Section '9.5 Web Configuration Files'
    if (Test-Path 'C:\inetpub') {
        $hits = @()
        foreach ($cfg in (Get-ChildItem 'C:\inetpub' -Recurse -Depth 6 -Filter 'web.config' -ErrorAction SilentlyContinue | Select-Object -First 200)) {
            $content = Get-Content -LiteralPath $cfg.FullName -Raw -ErrorAction SilentlyContinue
            if ($content -match '(?i)(password|pwd)\s*=\s*[^;"''\s]{3,}' -and $content -notmatch '(?i)configProtectionProvider') { $hits += $cfg.FullName }
        }
        if ($hits.Count -gt 0) {
            Write-Finding -Severity 'High' -Title 'web.config files with unencrypted credentials' -Detail 'Encrypt sections with aspnet_regiis or use managed identities'
            Write-Evidence ($hits -join "`n")
        }
        else { Write-Finding -Severity 'Pass' -Title 'No plaintext credentials found in IIS web.config files' }
    }
    else { Write-Finding -Severity 'Info' -Title 'IIS content directory (C:\inetpub) not present' }

    Write-Section '9.6 Group Policy Preference Passwords (SYSVOL)'
    if ($SkipSysvol) { Write-Finding -Severity 'Info' -Title 'Skipped (-SkipSysvol)' }
    elseif ($env:USERDNSDOMAIN) {
        try {
            $policies = "\\$env:USERDNSDOMAIN\SYSVOL\$env:USERDNSDOMAIN\Policies"
            if (Test-Path $policies) {
                $files = Get-ChildItem $policies -Recurse -Include 'Groups.xml', 'Services.xml', 'ScheduledTasks.xml', 'DataSources.xml', 'Drives.xml', 'Printers.xml' -ErrorAction SilentlyContinue
                $gpp = @($files | Select-String -Pattern 'cpassword="[^"]+"' -ErrorAction SilentlyContinue)
                if ($gpp.Count -gt 0) {
                    Write-Finding -Severity 'Critical' -Title 'Group Policy Preference passwords found in SYSVOL' -Detail 'cpassword uses a published AES key (MS14-025); any domain user can decrypt it'
                    Write-Evidence (($gpp | Select-Object -ExpandProperty Path -Unique) -join "`n")
                }
                else { Write-Finding -Severity 'Pass' -Title 'No GPP cpassword values in SYSVOL' }
            }
            else { Write-Finding -Severity 'Check' -Title 'SYSVOL not reachable from this host' }
        }
        catch { Write-Finding -Severity 'Check' -Title 'Could not search SYSVOL for GPP passwords' }
    }
    else { Write-Finding -Severity 'Info' -Title 'Not logged on with a domain account - SYSVOL check skipped' }

    Write-Section '9.7 Local Administrator Password Solution (LAPS)'
    $windowsLaps = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS' -ErrorAction SilentlyContinue) -or
                   (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS' -ErrorAction SilentlyContinue)
    $legacyLaps = (Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' 'AdmPwdEnabled') -eq 1 -or (Test-Path "$env:ProgramFiles\LAPS\CSE\AdmPwd.dll")
    if ($windowsLaps) { Write-Finding -Severity 'Pass' -Title 'Windows LAPS policy is configured' }
    elseif ($legacyLaps) { Write-Finding -Severity 'Low' -Title 'Legacy Microsoft LAPS is in use' -Detail 'Legacy LAPS is deprecated; migrate to Windows LAPS' }
    elseif ($Script:IsDC) { Write-Finding -Severity 'Info' -Title 'Domain controller: LAPS does not apply (use DSRM password management)' }
    else { Write-Finding -Severity 'Medium' -Title 'LAPS not detected' -Detail 'Local administrator passwords may be shared across hosts, enabling lateral movement' }
}

#===============================================================================
# PHASE 10: WINDOWS SECURITY FEATURES
#===============================================================================
function Invoke-Phase10-SecurityFeatures {
    Write-Banner 'PHASE 10: WINDOWS SECURITY FEATURES'

    Write-Section '10.1 BitLocker Drive Encryption'
    try {
        $volumes = @(Get-BitLockerVolume -ErrorAction Stop)
        foreach ($vol in $volumes) {
            $isOs = $vol.VolumeType -eq 'OperatingSystem'
            if ($vol.ProtectionStatus -eq 'On') {
                $protectors = ($vol.KeyProtector | ForEach-Object { $_.KeyProtectorType }) -join ', '
                Write-Finding -Severity 'Pass' -Title "BitLocker protection on for $($vol.MountPoint) ($($vol.EncryptionMethod))" -Detail "Protectors: $protectors"
                if ($isOs -and $protectors -notmatch 'Pin|StartupKey' -and -not $Script:IsServer) {
                    Write-Finding -Severity 'Low' -Title 'OS volume uses TPM-only unlock' -Detail 'Consider TPM+PIN for portable devices to resist DMA/bus-sniffing attacks'
                }
            }
            elseif ($isOs) { Write-Finding -Severity 'Medium' -Title "BitLocker is not protecting the OS volume ($($vol.MountPoint))" -Detail 'Data at rest can be read with physical access' }
            else { Write-Finding -Severity 'Low' -Title "BitLocker is not protecting $($vol.MountPoint)" }
        }
    }
    catch {
        Write-Finding -Severity 'Check' -Title 'Could not check BitLocker status (requires Administrator / BitLocker feature)'
    }

    Write-Section '10.2 Secure Boot'
    try {
        if (Confirm-SecureBootUEFI -ErrorAction Stop) { Write-Finding -Severity 'Pass' -Title 'Secure Boot is enabled' }
        else { Write-Finding -Severity 'Medium' -Title 'Secure Boot is disabled' -Detail 'Boot-level malware (bootkits) is not prevented' }
    }
    catch { Write-Finding -Severity 'Check' -Title 'Could not check Secure Boot (legacy BIOS, unsupported, or not elevated)' }

    Write-Section '10.3 Application Control (AppLocker / WDAC)'
    $appControl = $false
    try {
        $policy = Get-AppLockerPolicy -Effective -ErrorAction Stop
        $collections = @($policy.RuleCollections | Where-Object { $_.Count -gt 0 })
        if ($collections.Count -gt 0) {
            $appControl = $true
            Write-Finding -Severity 'Pass' -Title "AppLocker rules configured in $($collections.Count) collection(s)"
            Write-Evidence (($collections | ForEach-Object { "$($_.RuleCollectionType): $($_.EnforcementMode)" }) -join "`n")
            if ((Get-Service AppIDSvc -ErrorAction SilentlyContinue).Status -ne 'Running') {
                Write-Finding -Severity 'Medium' -Title 'AppLocker rules exist but the Application Identity service is not running' -Detail 'Rules are not enforced'
            }
        }
    }
    catch { }
    try {
        $dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction Stop
        if ($dg.CodeIntegrityPolicyEnforcementStatus -eq 2) { $appControl = $true; Write-Finding -Severity 'Pass' -Title 'WDAC / App Control for Business is enforced' }
        elseif ($dg.CodeIntegrityPolicyEnforcementStatus -eq 1) { Write-Finding -Severity 'Info' -Title 'WDAC / App Control for Business is in audit mode' }
    }
    catch { }
    if (-not $appControl) { Write-Finding -Severity 'Medium' -Title 'No application control policy enforced' -Detail 'Users can run arbitrary executables and scripts' }

    Write-Section '10.4 PowerShell Language Mode and Execution Policy'
    $mode = $ExecutionContext.SessionState.LanguageMode
    if ($mode -eq 'ConstrainedLanguage') { Write-Finding -Severity 'Pass' -Title 'PowerShell runs in Constrained Language Mode' }
    elseif ($Script:IsAdmin) { Write-Finding -Severity 'Info' -Title "PowerShell language mode: $mode (expected for administrators)" }
    else { Write-Finding -Severity 'Low' -Title "PowerShell language mode for standard users: $mode" -Detail 'Constrained Language Mode via WDAC/AppLocker limits PowerShell tradecraft' }
    try { Write-Finding -Severity 'Info' -Title "Execution policy (effective): $(Get-ExecutionPolicy)" -Detail 'Execution policy is not a security boundary' } catch { }

    Write-Section '10.5 Windows Script Host and SmartScreen'
    $wsh = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings' 'Enabled'
    if ($wsh -eq 0) { Write-Finding -Severity 'Pass' -Title 'Windows Script Host is disabled' }
    else { Write-Finding -Severity 'Low' -Title 'Windows Script Host is enabled' -Detail '.vbs/.js files can be executed (common phishing payloads)' }
    $smart = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen'
    if ($smart -eq 0) { Write-Finding -Severity 'Medium' -Title 'SmartScreen for Windows is disabled by policy' }
    elseif ($smart -eq 1) { Write-Finding -Severity 'Pass' -Title 'SmartScreen for Windows is enabled by policy' }
    else { Write-Finding -Severity 'Info' -Title 'SmartScreen not configured by policy (user can change it)' }
}

#===============================================================================
# SUMMARY AND REPORT GENERATION
#===============================================================================
function Get-Counts {
    $c = [ordered]@{ CRITICAL = 0; HIGH = 0; MEDIUM = 0; LOW = 0; CHECK = 0; PASS = 0; INFO = 0 }
    foreach ($f in $Script:Findings) { $c[$f.Severity]++ }
    return $c
}

function Get-OverallRisk {
    param($Counts)
    foreach ($s in @('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')) { if ($Counts[$s] -gt 0) { return $s } }
    return 'MINIMAL'
}

function Write-Summary {
    Write-Banner 'ASSESSMENT SUMMARY'
    $Script:CurrentSection = 'Summary'
    $c = Get-Counts
    Write-Line ''
    Write-Line ('  {0,-22} {1}' -f 'Host:', $env:COMPUTERNAME)
    Write-Line ('  {0,-22} {1}' -f 'OS:', $Script:OS.Caption)
    Write-Line ('  {0,-22} {1}' -f 'Assessed by:', "$env:USERDOMAIN\$env:USERNAME")
    Write-Line ('  {0,-22} {1}' -f 'Run as Administrator:', $Script:IsAdmin)
    Write-Line ('  {0,-22} {1}' -f 'Completed:', (Get-Date))
    Write-Line ''
    Write-Line '  -----------------------------------' 'White'
    Write-Line ('  Critical: {0}' -f $c.CRITICAL) 'Red'
    Write-Line ('  High:     {0}' -f $c.HIGH) 'DarkYellow'
    Write-Line ('  Medium:   {0}' -f $c.MEDIUM) 'Yellow'
    Write-Line ('  Low:      {0}' -f $c.LOW) 'Cyan'
    Write-Line ('  Check:    {0}' -f $c.CHECK) 'Magenta'
    Write-Line ('  Pass:     {0}' -f $c.PASS) 'Green'
    Write-Line ('  Info:     {0}' -f $c.INFO) 'Blue'
    Write-Line '  -----------------------------------' 'White'
    Write-Line ('  Overall Risk: {0}' -f (Get-OverallRisk $c)) 'White'

    $top = @($Script:Findings | Where-Object { $_.Severity -in @('CRITICAL', 'HIGH') })
    if ($top.Count -gt 0) {
        Write-Line ''
        Write-Line '  Critical and High findings:' 'White'
        foreach ($f in $top) {
            $color = 'DarkYellow'; if ($f.Severity -eq 'CRITICAL') { $color = 'Red' }
            Write-Line ('  [{0}] {1} {2}' -f $f.Severity, $f.Id, $f.Title) $color
        }
    }
    Write-Line ''
    Write-Line '  All findings should be verified manually against the environment''s'
    Write-Line '  security policy before reporting.'
}

function Protect-ReportFile {
    param([string]$Path)
    # Reports contain host details and possible credentials: restrict to the
    # current user, Administrators and SYSTEM.
    try {
        $acl = New-Object System.Security.AccessControl.FileSecurity
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($sid in @($Script:CurrentSid, 'S-1-5-32-544', 'S-1-5-18') | Where-Object { $_ } | Select-Object -Unique) {
            $id = New-Object System.Security.Principal.SecurityIdentifier($sid)
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, 'FullControl', 'Allow')))
        }
        Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
    }
    catch { }
}

function ConvertTo-HtmlText { param([string]$Text) return [System.Net.WebUtility]::HtmlEncode($Text) }

function Save-HtmlReport {
    param([string]$Path)
    $c = Get-Counts
    $risk = Get-OverallRisk $c
    $e = { param($t) ConvertTo-HtmlText $t }
    $sb = New-Object System.Text.StringBuilder
    $notAdmin = ''; if (-not $Script:IsAdmin) { $notAdmin = ' &middot; not run as Administrator' }
    [void]$sb.AppendLine(@"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>$($Script:Title) - $(& $e $env:COMPUTERNAME)</title>
<style>
:root { --bg:#0f172a; --panel:#111c33; --line:#22314f; --text:#e2e8f0; --muted:#94a3b8;
        --critical:#ef4444; --high:#f97316; --medium:#eab308; --low:#22d3ee; --check:#c084fc; --pass:#22c55e; --info:#60a5fa; }
* { box-sizing:border-box; }
body { margin:0; font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); }
header { padding:28px 32px 8px; } h1 { margin:0 0 4px; font-size:22px; } .meta { color:var(--muted); }
main { padding:0 32px 40px; }
.cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(110px,1fr)); gap:12px; margin:20px 0; }
.card { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:14px; text-align:center; cursor:pointer; user-select:none; }
.card.off { opacity:.35; } .card .n { font-size:28px; font-weight:700; } .card .l { color:var(--muted); text-transform:uppercase; font-size:11px; letter-spacing:.06em; }
.risk { display:inline-block; padding:4px 12px; border-radius:999px; font-weight:700; border:1px solid currentColor; }
input[type=search] { width:100%; max-width:420px; padding:9px 12px; border-radius:8px; border:1px solid var(--line); background:var(--panel); color:var(--text); }
table { width:100%; border-collapse:collapse; margin-top:14px; background:var(--panel); border-radius:10px; overflow:hidden; }
th, td { text-align:left; padding:9px 12px; border-bottom:1px solid var(--line); vertical-align:top; }
th { color:var(--muted); font-weight:600; font-size:12px; text-transform:uppercase; }
td.id { white-space:nowrap; color:var(--muted); font-family:ui-monospace,Menlo,Consolas,monospace; font-size:12px; }
.sev { font-weight:700; font-size:12px; } .detail { color:var(--muted); }
details summary { cursor:pointer; color:var(--muted); } pre { white-space:pre-wrap; word-break:break-word; font:12px/1.45 ui-monospace,Menlo,Consolas,monospace; margin:6px 0 0; }
.report pre { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:16px; }
.CRITICAL { color:var(--critical); } .HIGH { color:var(--high); } .MEDIUM { color:var(--medium); } .LOW { color:var(--low); }
.CHECK { color:var(--check); } .PASS { color:var(--pass); } .INFO { color:var(--info); } .MINIMAL { color:var(--pass); }
@media (max-width:700px) { header, main { padding-left:14px; padding-right:14px; } td.sec, th.sec { display:none; } }
</style>
</head>
<body>
<header>
<h1>$($Script:Title) Report</h1>
<div class="meta">$(& $e $env:COMPUTERNAME) &middot; $(& $e $Script:OS.Caption) &middot; $(Get-Date) &middot; v$($Script:Version)$notAdmin</div>
</header>
<main>
<p>Overall risk: <span class="risk $risk">$risk</span></p>
<div class="cards">
"@)
    foreach ($s in $c.Keys) {
        [void]$sb.AppendLine(('<div class="card {0}" data-sev="{0}"><div class="n">{1}</div><div class="l">{0}</div></div>' -f $s, $c[$s]))
    }
    [void]$sb.AppendLine('</div>')
    [void]$sb.AppendLine('<input type="search" id="q" placeholder="Filter findings..." aria-label="Filter findings">')
    [void]$sb.AppendLine('<table><thead><tr><th>ID</th><th>Severity</th><th class="sec">Section</th><th>Finding</th></tr></thead><tbody>')
    foreach ($f in $Script:Findings) {
        $row = '<tr data-sev="{0}"><td class="id">{1}</td><td class="sev {0}">{0}</td><td class="sec">{2}</td><td>{3}' -f $f.Severity, $f.Id, (& $e $f.Section), (& $e $f.Title)
        if ($f.Detail) { $row += '<div class="detail">{0}</div>' -f (& $e $f.Detail) }
        if ($f.Evidence.Count -gt 0) { $row += '<details><summary>Evidence</summary><pre>{0}</pre></details>' -f (& $e ($f.Evidence -join "`n")) }
        [void]$sb.AppendLine($row + '</td></tr>')
    }
    [void]$sb.AppendLine('</tbody></table>')
    [void]$sb.AppendLine('<details class="report"><summary><h2 style="display:inline;font-size:16px">Full text report</h2></summary><pre>')
    [void]$sb.AppendLine((& $e $Script:Report.ToString()))
    [void]$sb.AppendLine(@'
</pre></details>
</main>
<script>
const hidden = new Set(["INFO"]);
const q = document.getElementById("q");
function apply() {
  const term = q.value.toLowerCase();
  document.querySelectorAll("tbody tr").forEach(r => {
    r.style.display = (!hidden.has(r.dataset.sev) && r.textContent.toLowerCase().includes(term)) ? "" : "none";
  });
  document.querySelectorAll(".card").forEach(c => c.classList.toggle("off", hidden.has(c.dataset.sev)));
}
document.querySelectorAll(".card").forEach(c => c.addEventListener("click", () => {
  hidden.has(c.dataset.sev) ? hidden.delete(c.dataset.sev) : hidden.add(c.dataset.sev); apply();
}));
q.addEventListener("input", apply);
apply();
</script>
</body>
</html>
'@)
    [System.IO.File]::WriteAllText($Path, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))
}

function Save-Report {
    $saved = @()
    try {
        $dir = Split-Path -Parent $OutputPath
        if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        [System.IO.File]::WriteAllText($OutputPath, $Script:Report.ToString(), (New-Object System.Text.UTF8Encoding($true)))
        $saved += $OutputPath
    }
    catch {
        Write-Host ('[-] Failed to save report: {0}' -f $_.Exception.Message) -ForegroundColor Red
        return
    }

    if ($Json) {
        try {
            $c = Get-Counts
            $doc = [ordered]@{
                tool      = 'windows-build-review'
                version   = $Script:Version
                host      = $env:COMPUTERNAME
                os        = $Script:OS.Caption
                build     = $Script:OS.BuildNumber
                generated = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                elevated  = $Script:IsAdmin
                summary   = [ordered]@{ critical = $c.CRITICAL; high = $c.HIGH; medium = $c.MEDIUM; low = $c.LOW; check = $c.CHECK; pass = $c.PASS; info = $c.INFO; overall_risk = (Get-OverallRisk $c) }
                findings  = @($Script:Findings | ForEach-Object {
                        [ordered]@{ id = $_.Id; severity = $_.Severity; section = $_.Section; title = $_.Title; detail = $_.Detail; evidence = [string[]]$_.Evidence.ToArray() }
                    })
            }
            $path = "$($Script:OutputBase).json"
            [System.IO.File]::WriteAllText($path, ($doc | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
            $saved += $path
        }
        catch { Write-Host ('[-] Failed to save JSON: {0}' -f $_.Exception.Message) -ForegroundColor Red }
    }

    if ($Csv) {
        try {
            $path = "$($Script:OutputBase).csv"
            $guard = { param($v) if ("$v" -match '^[=+\-@]') { "'$v" } else { "$v" } }
            $Script:Findings | ForEach-Object {
                [PSCustomObject]@{
                    ID       = $_.Id
                    Severity = $_.Severity
                    Section  = & $guard $_.Section
                    Title    = & $guard $_.Title
                    Detail   = & $guard $_.Detail
                    Evidence = & $guard (($_.Evidence | Select-Object -First 50) -join ' | ')
                }
            } | Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8
            $saved += $path
        }
        catch { Write-Host ('[-] Failed to save CSV: {0}' -f $_.Exception.Message) -ForegroundColor Red }
    }

    if ($HTMLReport) {
        try {
            $path = "$($Script:OutputBase).html"
            Save-HtmlReport -Path $path
            $saved += $path
        }
        catch { Write-Host ('[-] Failed to save HTML report: {0}' -f $_.Exception.Message) -ForegroundColor Red }
    }

    foreach ($p in $saved) {
        Protect-ReportFile $p
        if (-not $Quiet) { Write-Host ('[+] Saved: {0}' -f $p) -ForegroundColor Green }
    }
}

#===============================================================================
# MAIN EXECUTION
#===============================================================================
function Main {
    try { $Script:OS = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop }
    catch { $Script:OS = [PSCustomObject]@{ Caption = 'Unknown Windows'; BuildNumber = '0'; Version = ''; ProductType = 1 } }
    $Script:IsServer = [int]$Script:OS.ProductType -ne 1
    $Script:IsDC = [int]$Script:OS.ProductType -eq 2

    Write-Line ''
    Write-Line '+==============================================================================+' 'Cyan'
    Write-Line '|                         WINDOWS BUILD REVIEW SCRIPT                          |' 'Cyan'
    Write-Line ('|                               Version {0,-39}|' -f $Script:Version) 'Cyan'
    Write-Line '+==============================================================================+' 'Cyan'
    Write-Line ''
    Write-Line ('[*] Target host:          {0}' -f $env:COMPUTERNAME) 'Yellow'
    Write-Line ('[*] Assessment date:      {0}' -f (Get-Date)) 'Yellow'
    Write-Line ('[*] Running as admin:     {0}' -f $Script:IsAdmin) 'Yellow'
    Write-Line ('[*] PowerShell version:   {0}' -f $PSVersionTable.PSVersion) 'Yellow'
    Write-Line ('[*] Report file:          {0}' -f $OutputPath) 'Yellow'
    if (-not $Script:IsAdmin) {
        Write-Line '[!] Not running as Administrator - many checks will be incomplete.' 'DarkYellow'
    }

    Invoke-Phase1-PatchLevel
    Invoke-Phase2-UserReview
    Invoke-Phase3-RemoteAccess
    Invoke-Phase4-SecurityConfig
    Invoke-Phase5-Firewall
    Invoke-Phase6-AntiVirus
    Invoke-Phase7-AuditLogging
    if ($SkipPrivEsc) {
        Write-Banner 'PHASE 8: PRIVILEGE ESCALATION ANALYSIS'
        Write-Line 'Skipped (-SkipPrivEsc)'
    }
    else {
        Invoke-Phase8-PrivilegeEscalation
    }
    Invoke-Phase9-CredentialExposure
    Invoke-Phase10-SecurityFeatures

    Write-Summary
    Save-Report

    $c = Get-Counts
    if ($c.CRITICAL -gt 0) { $Script:ExitCode = 2 }
    elseif ($c.HIGH -gt 0) { $Script:ExitCode = 1 }
}

Main | Out-Null
if (-not $Quiet) { Write-Host '[+] Assessment complete.' -ForegroundColor Green }
exit $Script:ExitCode
