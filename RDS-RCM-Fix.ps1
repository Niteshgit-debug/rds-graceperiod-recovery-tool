#Requires -Version 5.1
<#
.SYNOPSIS
    RDS RCM Registry Fix — Ownership, Permissions, Grace Period & Service Restart Helper

.DESCRIPTION
    Menu-driven script that connects to servers via WinRM from your jumphost.
    No vCenter console access required.

    Menu Options:
      1. Audit    — Check RDS grace period days remaining + licensing status
      2. Perms    — Take ownership + grant Full Control on RCM registry key
      3. Delete   — Delete GracePeriod subkey remotely via WinRM
      4. Restart  — Restart Remote Desktop Services (TermService)
      5. Full Fix — Perms + Delete + Restart all together (complete end-to-end)
      6. Exit

    WHY NO vCenter NEEDED:
      WinRM (port 5985) works independently of RDP. Even when RDP is broken
      due to RDS licensing grace period expiry, WinRM still functions.
      All operations run remotely via Invoke-Command from your jumphost.

    REGISTRY PATHS:
      RCM Key    : HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server\RCM
      GracePeriod: HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server\RCM\GracePeriod

    RECOMMENDED USAGE:
      Run Option 1 (Audit) first to confirm the problem.
      Run Option 5 (Full Fix) for a complete one-shot fix.
      Follow the "What Next" guidance shown after each action.

.PARAMETER ComputerName
    One or more server names. Example: -ComputerName SRV01,SRV02,SRV03

.PARAMETER ComputerListFile
    Path to a text file with one server name per line.
    Lines starting with # are treated as comments and skipped.

.EXAMPLE
    .\RDS-RCM-Fix.ps1
    # No parameters — prompts for server name(s) via GUI input box

.EXAMPLE
    .\RDS-RCM-Fix.ps1 -ComputerName RDSH01

.EXAMPLE
    .\RDS-RCM-Fix.ps1 -ComputerName RDSH01,RDSH02,RDSH03

.EXAMPLE
    .\RDS-RCM-Fix.ps1 -ComputerListFile C:\Servers\rds-servers.txt
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string[]]$ComputerName,

    [Parameter(Mandatory = $false)]
    [string]$ComputerListFile
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ────────────────────────────────────────────────────────────────────────────
#  CONSTANTS
# ────────────────────────────────────────────────────────────────────────────

$RCM_DISPLAY_PATH   = "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server\RCM"
$GRACE_DISPLAY_PATH = "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server\RCM\GracePeriod"
$RCM_SUBKEY         = "SYSTEM\CurrentControlSet\Control\Terminal Server\RCM"

# WinRM operation timeout: 30s per call, 15s to open session
$script:SessionOpt  = New-PSSessionOption -OperationTimeout 30000 -OpenTimeout 15000

# ────────────────────────────────────────────────────────────────────────────
#  TRANSCRIPT — full audit log saved to Desktop
# ────────────────────────────────────────────────────────────────────────────

$script:LogPath = "$env:USERPROFILE\Desktop\RDS-Fix-$(Get-Date -Format yyyyMMdd_HHmmss).log"
Start-Transcript -Path $script:LogPath -Append | Out-Null
Write-Host "  Transcript : $script:LogPath" -ForegroundColor DarkGray

# ────────────────────────────────────────────────────────────────────────────
#  LOAD ASSEMBLIES
# ────────────────────────────────────────────────────────────────────────────

Add-Type -AssemblyName System.Windows.Forms  | Out-Null
Add-Type -AssemblyName Microsoft.VisualBasic | Out-Null

# ────────────────────────────────────────────────────────────────────────────
#  P/INVOKE: SeTakeOwnershipPrivilege + SeRestorePrivilege
#  Compiled on the REMOTE server inside Invoke-Command session.
#  Includes proper return-value and GetLastError checks.
# ────────────────────────────────────────────────────────────────────────────

$script:PrivilegeCode = @'
using System;
using System.Runtime.InteropServices;
using System.Diagnostics;
using System.ComponentModel;

public class TokenPrivilege {

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool AdjustTokenPrivileges(
        IntPtr htok, bool disall, ref TokPriv1Luid newst,
        int len, IntPtr prev, IntPtr relen);

    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr h, int acc, ref IntPtr phtok);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool LookupPrivilegeValue(string host, string name, ref long pluid);

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    internal struct TokPriv1Luid {
        public int  Count;
        public long Luid;
        public int  Attr;
    }

    const int SE_PRIVILEGE_ENABLED    = 0x00000002;
    const int TOKEN_QUERY             = 0x00000008;
    const int TOKEN_ADJUST_PRIVILEGES = 0x00000020;
    const int ERROR_NOT_ALL_ASSIGNED  = 1300;

    public static void Enable(string privilege) {
        TokPriv1Luid tp;
        IntPtr hproc = Process.GetCurrentProcess().Handle;
        IntPtr htok  = IntPtr.Zero;

        // Check OpenProcessToken succeeded
        if (!OpenProcessToken(hproc, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, ref htok))
            throw new Win32Exception(Marshal.GetLastWin32Error(),
                "OpenProcessToken failed for privilege: " + privilege);

        tp.Count = 1;
        tp.Luid  = 0;
        tp.Attr  = SE_PRIVILEGE_ENABLED;

        // Check privilege name is valid
        if (!LookupPrivilegeValue(null, privilege, ref tp.Luid))
            throw new Win32Exception(Marshal.GetLastWin32Error(),
                "LookupPrivilegeValue failed for: " + privilege);

        AdjustTokenPrivileges(htok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);

        // ERROR_NOT_ALL_ASSIGNED means the token does not hold this privilege
        int err = Marshal.GetLastWin32Error();
        if (err == ERROR_NOT_ALL_ASSIGNED)
            throw new InvalidOperationException(
                "Privilege not present in token (account may not be a local admin): " + privilege);
    }
}
'@

# ────────────────────────────────────────────────────────────────────────────
#  HELPER: GET TARGET SERVERS
# ────────────────────────────────────────────────────────────────────────────

function Get-TargetServers {
    $list = [System.Collections.Generic.List[string]]::new()

    if ($ComputerName) {
        foreach ($c in $ComputerName) {
            if (-not [string]::IsNullOrWhiteSpace($c)) { $list.Add($c.Trim()) }
        }
    }

    if ($ComputerListFile) {
        if (-not (Test-Path -LiteralPath $ComputerListFile)) {
            throw "Server list file not found: $ComputerListFile"
        }
        Get-Content -LiteralPath $ComputerListFile -Encoding UTF8 | ForEach-Object {
            $line = $_.Trim()
            if ($line -and -not $line.StartsWith('#')) { $list.Add($line) }
        }
    }

    # No parameters — ask interactively via GUI input box
    # NOTE: using $serverInput instead of $input ($input is a PowerShell automatic variable)
    if ($list.Count -eq 0) {
        $serverInput = [Microsoft.VisualBasic.Interaction]::InputBox(
            "Enter server name(s).`nFor multiple servers use comma separation:`n  RDSH01, RDSH02, RDSH03",
            "Target Servers",
            ""
        )
        if ([string]::IsNullOrWhiteSpace($serverInput)) {
            Write-Host "No servers entered. Exiting." -ForegroundColor Yellow
            Stop-Transcript | Out-Null
            exit
        }
        $serverInput.Split(',') | ForEach-Object {
            $s = $_.Trim()
            if ($s) { $list.Add($s) }
        }
    }

    return [string[]]($list | Sort-Object -Unique)
}

# ────────────────────────────────────────────────────────────────────────────
#  HELPER: GUI POPUPS
# ────────────────────────────────────────────────────────────────────────────

function Show-ConfirmPopup {
    param(
        [string]   $Title,
        [string[]] $ActionLines,
        [string[]] $Servers
    )

    $serverBlock = ($Servers | ForEach-Object { "   $_" }) -join "`n"
    $actionBlock = ($ActionLines | ForEach-Object { "   $_" }) -join "`n"

    $message = @"
TARGET SERVERS ($($Servers.Count)):
$serverBlock

ACTIONS THAT WILL BE PERFORMED:
$actionBlock

REGISTRY KEY:
   $RCM_DISPLAY_PATH

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Do you want to proceed?
"@

    $result = [System.Windows.Forms.MessageBox]::Show(
        $message,
        $Title,
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Warning,
        [System.Windows.Forms.MessageBoxDefaultButton]::Button2
    )

    return ($result -eq [System.Windows.Forms.DialogResult]::Yes)
}

function Show-InfoPopup {
    param([string]$Title, [string]$Message)
    [System.Windows.Forms.MessageBox]::Show(
        $Message, $Title,
        [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::Information
    ) | Out-Null
}

function Show-ResultsPopup {
    param([string]$Title, [object[]]$Results)
    $lines = $Results | ForEach-Object {
        "[$($_.Status)] $($_.Server)$(if ($_.Error) { " — $($_.Error)" })"
    }
    Show-InfoPopup -Title $Title -Message ($lines -join "`n")
}

# ────────────────────────────────────────────────────────────────────────────
#  HELPER: WHAT NEXT POPUP
#  Shows context-aware next steps after each action completes.
# ────────────────────────────────────────────────────────────────────────────

function Show-WhatNext {
    param(
        [ValidateSet('Audit','Perms','Delete','Restart','FullFix','RDSLicense')]
        [string]$After,
        [object[]]$Results
    )

    $anyFailed  = $Results | Where-Object { $_.Status -notin @('OK','SUCCESS','DELETED','NOT_FOUND','Running','CONFIGURED') }
    $allSuccess = -not $anyFailed

    # Centralised option name reference — used consistently in all popups
    $opt = @{
        '1' = 'Option 1 (Audit)'
        '2' = 'Option 2 (Perms)'
        '3' = 'Option 3 (Delete)'
        '4' = 'Option 4 (Restart)'
        '5' = 'Option 5 (Full Fix)'
        '6' = 'Option 6 (RDS Licensing)'
        '7' = 'Option 7 (Exit)'
    }

    $lines = @()

    switch ($After) {

        'Audit' {
            $lines += "WHAT TO DO NEXT — after $($opt['1']):"
            $lines += "══════════════════════════════════════"
            $lines += ""

            $expired  = $Results | Where-Object { ($_.GraceDaysLeft -as [int]) -eq 0 }
            $critical = $Results | Where-Object { ($_.GraceDaysLeft -as [int]) -gt 0 -and ($_.GraceDaysLeft -as [int]) -lt 30 }
            $ok       = $Results | Where-Object { ($_.GraceDaysLeft -as [int]) -ge 30 }

            if ($expired) {
                $lines += "*** GRACE EXPIRED — RDP broken on these servers:"
                $expired | ForEach-Object { $lines += "   • $($_.Server)" }
                $lines += "   → Run $($opt['5']) immediately to fix RDP."
                $lines += ""
            }
            if ($critical) {
                $lines += "!! CRITICAL — Grace period < 30 days:"
                $critical | ForEach-Object { $lines += "   • $($_.Server) — $($_.GraceDaysLeft) days left" }
                $lines += "   → Run $($opt['5']) before RDP breaks."
                $lines += ""
            }
            if ($ok) {
                $lines += "OK — Sufficient grace remaining:"
                $ok | ForEach-Object { $lines += "   • $($_.Server) — $($_.GraceDaysLeft) days left" }
                $lines += ""
            }
            $lines += "────────────────────────────────────────"
            $lines += "LONG-TERM FIX — stops this recurring:"
            $lines += ""
            $lines += "  $($opt['6']) sets the license server + mode"
            $lines += "  on these servers remotely via WinRM."
            $lines += ""
            $lines += "  What it does:"
            $lines += "   a. Prompts for your RDS License Server name"
            $lines += "   b. Prompts for licensing mode (Per User / Per Device)"
            $lines += "   c. Applies both settings via CIM on each server"
            $lines += "   d. Optionally restarts TermService after"
            $lines += ""
            $lines += "  Pre-requisite: You must have an activated RDS License"
            $lines += "  Server with CALs installed first."
            $lines += "  If you do not have one yet — skip $($opt['6']) for now"
            $lines += "  and run $($opt['5']) to restore RDP access first."
        }

        'Perms' {
            $lines += "WHAT TO DO NEXT — after $($opt['2']):"
            $lines += "══════════════════════════════════════"
            $lines += ""
            if ($allSuccess) {
                $lines += "OK Full Control granted on RCM key."
                $lines += ""
                $lines += "NEXT STEPS (choose one):"
                $lines += "   → $($opt['3']) — Delete GracePeriod key now that you have Full Control"
                $lines += "      Then run $($opt['4']) to restart TermService"
                $lines += ""
                $lines += "   → $($opt['5']) — Does Delete + Restart together in one shot"
                $lines += ""
                $lines += "GracePeriod key path:"
                $lines += "   $GRACE_DISPLAY_PATH"
            } else {
                $lines += "WARNING: Some servers failed. Check errors above."
                $lines += ""
                $lines += "COMMON CAUSES:"
                $lines += "   • Account is not a local Administrator on the target server"
                $lines += "   • WinRM session not running elevated (UAC)"
                $lines += "   • SeTakeOwnershipPrivilege not present in your token"
                $lines += ""
                $lines += "NEXT STEPS:"
                $lines += "   → Verify your account has local admin rights on each server"
                $lines += "   → Re-run $($opt['2']) with an account in local Administrators group"
                $lines += "   → Check transcript for full error details:"
                $lines += "      $script:LogPath"
            }
        }

        'Delete' {
            $lines += "WHAT TO DO NEXT — after $($opt['3']):"
            $lines += "══════════════════════════════════════"
            $lines += ""
            $deleted  = $Results | Where-Object { $_.Status -eq 'DELETED' }
            $notFound = $Results | Where-Object { $_.Status -eq 'NOT_FOUND' }
            $failed   = $Results | Where-Object { $_.Status -notin @('DELETED','NOT_FOUND') }

            if ($deleted) {
                $lines += "OK GracePeriod key deleted on:"
                $deleted | ForEach-Object { $lines += "   • $($_.Server)" }
                $lines += ""
                $lines += "   → Run $($opt['4']) to restart TermService"
                $lines += "      RDP will be available again after restart"
                $lines += ""
            }
            if ($notFound) {
                $lines += "INFO GracePeriod key already absent on:"
                $notFound | ForEach-Object { $lines += "   • $($_.Server)" }
                $lines += "   → Still run $($opt['4']) to refresh TermService"
                $lines += ""
            }
            if ($failed) {
                $lines += "FAILED Deletion failed on:"
                $failed | ForEach-Object { $lines += "   • $($_.Server) — $($_.Error)" }
                $lines += ""
                $lines += "   → Most likely cause: Full Control not yet set on RCM key"
                $lines += "   → Run $($opt['2']) first, then retry $($opt['3'])"
                $lines += "   → Or run $($opt['5']) which does both automatically"
            }
        }

        'Restart' {
            $lines += "WHAT TO DO NEXT — after $($opt['4']):"
            $lines += "══════════════════════════════════════"
            $lines += ""
            $running = $Results | Where-Object { $_.Status -eq 'Running' }
            $notRun  = $Results | Where-Object { $_.Status -ne 'Running' }

            if ($running) {
                $lines += "OK TermService is Running on:"
                $running | ForEach-Object { $lines += "   • $($_.Server)" }
                $lines += ""
                $lines += "   → Try RDP now — it should work"
                $lines += "   → Run $($opt['1']) to confirm grace days have reset"
                $lines += ""
            }
            if ($notRun) {
                $lines += "WARNING TermService may not be Running on:"
                $notRun | ForEach-Object { $lines += "   • $($_.Server) — Status: $($_.Status)" }
                $lines += ""
                $lines += "   → Wait 15–20 seconds and try RDP"
                $lines += "   → Run $($opt['1']) to check current TermService status"
            }
            $lines += ""
            $lines += "────────────────────────────────────────"
            $lines += "LONG-TERM — prevent this recurring:"
            $lines += "   → $($opt['6']) — Configure RDS license server + mode"
            $lines += "      (only if you have an activated RDS License Server with CALs)"
            $lines += "   → Run $($opt['1']) monthly to monitor grace days"
        }

        'FullFix' {
            $lines += "WHAT TO DO NEXT — after $($opt['5']):"
            $lines += "══════════════════════════════════════"
            $lines += ""
            if ($allSuccess) {
                $lines += "OK All steps completed successfully."
                $lines += ""
                $lines += "IMMEDIATE:"
                $lines += "   1. Try RDP to each server — should work now"
                $lines += "   2. Run $($opt['1']) to confirm grace days reset"
                $lines += "      Grace period resets to 120 days after deletion"
                $lines += ""
                $lines += "SHORT-TERM (this week) — find the root cause:"
                $lines += "   3. Do you have an RDS License Server?"
                $lines += "      • If YES  → go to step 4"
                $lines += "      • If NO   → you need to set one up first, then step 4"
                $lines += "      • Is it reachable from these servers (firewall, DNS)?"
                $lines += "      • Does it have valid activated RDS CALs installed?"
                $lines += ""
                $lines += "LONG-TERM — permanent fix (stops recurrence):"
                $lines += "   4. Run $($opt['6']) to configure license server + mode"
                $lines += "      remotely on all servers via WinRM"
                $lines += "      This sets:"
                $lines += "        • RD licensing mode  (Per User or Per Device)"
                $lines += "        • License server name on each server"
                $lines += "   5. Set a monthly reminder to run $($opt['1']) (Audit)"
                $lines += "      to monitor grace days and catch issues early"
            } else {
                $lines += "WARNING Some steps failed on one or more servers."
                $lines += ""
                $lines += "FAILURES:"
                $anyFailed | ForEach-Object {
                    $lines += "   [$($_.Server)] $($_.Action) — $($_.Status)"
                    if ($_.Error) { $lines += "      Error: $($_.Error)" }
                }
                $lines += ""
                $lines += "NEXT STEPS:"
                $lines += "   → Check account has local admin rights on failed servers"
                $lines += "   → Verify WinRM: Test-WSMan -ComputerName <server>"
                $lines += "   → Re-run $($opt['5']) on the failed servers only"
                $lines += "   → Check transcript for full details:"
                $lines += "      $script:LogPath"
            }
        }

        'RDSLicense' {
            $lines += "WHAT TO DO NEXT — after $($opt['6']):"
            $lines += "══════════════════════════════════════"
            $lines += ""
            if ($allSuccess) {
                $lines += "OK License server and mode configured on all servers."
                $lines += ""
                $lines += "VERIFY THE FIX:"
                $lines += "   1. Run $($opt['1']) to confirm:"
                $lines += "      • License server shows as configured"
                $lines += "      • Licensing mode is set correctly"
                $lines += "      • Grace days should stabilise (not keep counting down)"
                $lines += ""
                $lines += "IF GRACE DAYS STILL COUNT DOWN after configuring:"
                $lines += "   • License server is not reachable — check firewall / DNS"
                $lines += "   • License server is not activated — activate via RD Licensing Manager"
                $lines += "   • No CALs installed — install Per User or Per Device CALs"
                $lines += "   • Wrong licensing mode — Per User CALs need Per User mode"
                $lines += ""
                $lines += "FIREWALL PORTS required between RD Session Host and License Server:"
                $lines += "   • TCP 135  (RPC Endpoint Mapper)"
                $lines += "   • TCP 49152–65535  (RPC Dynamic ports)"
                $lines += ""
                $lines += "GPO (alternative to WMI — applies to new servers automatically):"
                $lines += "   Path: Computer Config > Admin Templates >"
                $lines += "         Windows Components > RDS > RD Session Host > Licensing"
                $lines += "   Set: 'Use the specified RD license servers' = <server name>"
                $lines += "   Set: 'Set the Remote Desktop licensing mode' = Per User/Device"
            } else {
                $lines += "WARNING Some servers failed to configure."
                $lines += ""
                $anyFailed | ForEach-Object {
                    $lines += "   [$($_.Server)] — $($_.Status)"
                    if ($_.Error) { $lines += "      Error: $($_.Error)" }
                }
                $lines += ""
                $lines += "NEXT STEPS:"
                $lines += "   → Verify WinRM access: Test-WSMan -ComputerName <server>"
                $lines += "   → Re-run $($opt['6']) on failed servers"
                $lines += "   → Check transcript: $script:LogPath"
            }
        }
    }

    Show-InfoPopup -Title "What To Do Next" -Message ($lines -join "`n")
}

# ────────────────────────────────────────────────────────────────────────────
#  HELPER: CONSOLE
# ────────────────────────────────────────────────────────────────────────────

function Write-Banner {
    Write-Host ""
    Write-Host "  ╔══════════════════════════════════════════════════════╗" -ForegroundColor DarkCyan
    Write-Host "  ║       RDS RCM Fix — Jumphost Helper Script           ║" -ForegroundColor Cyan
    Write-Host "  ║  WinRM-based | No vCenter required                   ║" -ForegroundColor DarkCyan
    Write-Host "  ╚══════════════════════════════════════════════════════╝" -ForegroundColor DarkCyan
}

function Show-Menu {
    param([string[]]$Servers, [string]$CredUser)
    Write-Host ""
    Write-Host "  Servers  : " -NoNewline -ForegroundColor DarkGray
    Write-Host ($Servers -join ', ') -ForegroundColor White
    Write-Host "  Account  : " -NoNewline -ForegroundColor DarkGray
    Write-Host $CredUser -ForegroundColor White
    Write-Host "  Log      : " -NoNewline -ForegroundColor DarkGray
    Write-Host $script:LogPath -ForegroundColor DarkGray
    Write-Host ""
    Write-Host "  ┌────────────────────────────────────────────────────────────────┐" -ForegroundColor DarkGray
    Write-Host "  │  1 — Audit        Check RDS grace period + license status     │" -ForegroundColor Gray
    Write-Host "  │  2 — Perms        Take ownership + Full Control on RCM key    │" -ForegroundColor Yellow
    Write-Host "  │  3 — Delete       Delete GracePeriod key (requires Perms)     │" -ForegroundColor Yellow
    Write-Host "  │  4 — Restart      Restart Remote Desktop Services             │" -ForegroundColor Yellow
    Write-Host "  │  5 — Full Fix     Perms + Delete + Restart  [FIX RDP NOW]     │" -ForegroundColor Green
    Write-Host "  │  6 — RDS License  Set license server + mode [LONG-TERM FIX]   │" -ForegroundColor Cyan
    Write-Host "  │  7 — Exit                                                      │" -ForegroundColor DarkGray
    Write-Host "  └────────────────────────────────────────────────────────────────┘" -ForegroundColor DarkGray
}

function Write-ServerHeader {
    param([string]$Server, [int]$Index, [int]$Total)
    Write-Host ""
    Write-Host "  [$Index/$Total] $Server" -ForegroundColor Cyan
    Write-Host ("  " + ("─" * 50)) -ForegroundColor DarkGray
}

# ────────────────────────────────────────────────────────────────────────────
#  REMOTE SCRIPT: AUDIT
# ────────────────────────────────────────────────────────────────────────────

$script:AuditBlock = {
    $ErrorActionPreference = 'Stop'
    try {
        $ts    = Get-CimInstance -Namespace root/cimv2/TerminalServices `
                                 -ClassName Win32_TerminalServiceSetting
        $grace = Invoke-CimMethod -InputObject $ts -MethodName GetGracePeriodDays
        $ls    = Invoke-CimMethod -InputObject $ts -MethodName GetSpecifiedLicenseServerList
        $svc   = Get-Service -Name TermService -ErrorAction SilentlyContinue

        try {
            $acl   = Get-Acl -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\RCM'
            $owner = $acl.Owner
        }
        catch { $owner = "Unable to read (access denied)" }

        [pscustomobject]@{
            Server            = $env:COMPUTERNAME
            GraceDaysLeft     = $grace.DaysLeft          # integer
            LicensingMode     = $ts.LicensingDescription
            LicenseServers    = if ($ls.SpecifiedLSList) { $ls.SpecifiedLSList -join ', ' } else { 'Not configured' }
            TermServiceStatus = if ($svc) { $svc.Status.ToString() } else { 'Not Found' }
            RCMKeyOwner       = $owner
            Status            = 'OK'
            Error             = ''
        }
    }
    catch {
        [pscustomobject]@{
            Server            = $env:COMPUTERNAME
            GraceDaysLeft     = $null     # null, not string, so -as [int] returns $null cleanly
            LicensingMode     = 'N/A'
            LicenseServers    = 'N/A'
            TermServiceStatus = 'N/A'
            RCMKeyOwner       = 'N/A'
            Status            = 'ERROR'
            Error             = $_.Exception.Message
        }
    }
}

# ────────────────────────────────────────────────────────────────────────────
#  REMOTE SCRIPT: TAKE OWNERSHIP + FULL CONTROL
#  P/Invoke is passed as a string argument and compiled on the remote server.
#  Proper error checking on every Win32 call — no silent failures.
# ────────────────────────────────────────────────────────────────────────────

function Build-PermScript {
    param([string]$PrivCode, [string]$SubKey)

    return [scriptblock]::Create(@"
param([string]`$PrivCode, [string]`$SubKey)
`$ErrorActionPreference = 'Stop'
try {
    if (-not ([System.Management.Automation.PSTypeName]'TokenPrivilege').Type) {
        Add-Type -TypeDefinition `$PrivCode
    }

    # Enable required privileges — throws if account does not hold them
    [TokenPrivilege]::Enable('SeTakeOwnershipPrivilege')
    [TokenPrivilege]::Enable('SeRestorePrivilege')

    `$identity = [System.Security.Principal.NTAccount]"`$env:USERDOMAIN\`$env:USERNAME"

    # Open with TakeOwnership rights and set owner
    `$regKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
        `$SubKey,
        [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
        [System.Security.AccessControl.RegistryRights]::TakeOwnership
    )
    if (-not `$regKey) { throw "Cannot open RCM key with TakeOwnership rights — check account privileges" }

    `$acl = `$regKey.GetAccessControl([System.Security.AccessControl.AccessControlSections]::None)
    `$acl.SetOwner(`$identity)
    `$regKey.SetAccessControl(`$acl)
    `$regKey.Close()

    # Re-open with ChangePermissions rights and grant Full Control
    `$regKey2 = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
        `$SubKey,
        [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
        [System.Security.AccessControl.RegistryRights]::ChangePermissions
    )
    if (-not `$regKey2) { throw "Cannot open RCM key with ChangePermissions rights after ownership change" }

    `$acl2 = `$regKey2.GetAccessControl()
    `$rule  = New-Object System.Security.AccessControl.RegistryAccessRule(
        `$identity,
        [System.Security.AccessControl.RegistryRights]::FullControl,
        [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',
        [System.Security.AccessControl.PropagationFlags]::None,
        [System.Security.AccessControl.AccessControlType]::Allow
    )
    `$acl2.SetAccessRule(`$rule)
    `$regKey2.SetAccessControl(`$acl2)
    `$regKey2.Close()

    [pscustomobject]@{
        Server  = `$env:COMPUTERNAME
        Action  = 'TakeOwnership + FullControl'
        Owner   = `$identity.Value
        KeyPath = "HKEY_LOCAL_MACHINE\`$SubKey"
        Status  = 'SUCCESS'
        Error   = ''
    }
}
catch {
    [pscustomobject]@{
        Server  = `$env:COMPUTERNAME
        Action  = 'TakeOwnership + FullControl'
        Owner   = ''
        KeyPath = "HKEY_LOCAL_MACHINE\`$SubKey"
        Status  = 'FAILED'
        Error   = `$_.Exception.Message
    }
}
"@)
}

# ────────────────────────────────────────────────────────────────────────────
#  REMOTE SCRIPT: DELETE GRACEPERIOD KEY
# ────────────────────────────────────────────────────────────────────────────

$script:DeleteBlock = {
    $ErrorActionPreference = 'Stop'
    $gracePath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\RCM\GracePeriod'

    try {
        if (Test-Path -Path $gracePath) {
            Remove-Item -Path $gracePath -Recurse -Force
            [pscustomobject]@{
                Server  = $env:COMPUTERNAME
                Action  = 'Delete GracePeriod'
                KeyPath = $gracePath
                Status  = 'DELETED'
                Error   = ''
            }
        }
        else {
            [pscustomobject]@{
                Server  = $env:COMPUTERNAME
                Action  = 'Delete GracePeriod'
                KeyPath = $gracePath
                Status  = 'NOT_FOUND'
                Error   = 'GracePeriod key not present — may already have been deleted'
            }
        }
    }
    catch {
        [pscustomobject]@{
            Server  = $env:COMPUTERNAME
            Action  = 'Delete GracePeriod'
            KeyPath = $gracePath
            Status  = 'FAILED'
            Error   = $_.Exception.Message
        }
    }
}

# ────────────────────────────────────────────────────────────────────────────
#  REMOTE SCRIPT: RESTART TERMSERVICE
#  Polls up to 30 seconds for Running status instead of fixed 3s sleep.
# ────────────────────────────────────────────────────────────────────────────

$script:RestartBlock = {
    $ErrorActionPreference = 'Stop'
    try {
        Restart-Service -Name TermService -Force

        # Poll up to 30 seconds for Running status
        $deadline = (Get-Date).AddSeconds(30)
        $svc      = $null
        do {
            Start-Sleep -Seconds 2
            $svc = Get-Service -Name TermService -ErrorAction SilentlyContinue
        } while (($null -eq $svc -or $svc.Status -ne 'Running') -and (Get-Date) -lt $deadline)

        [pscustomobject]@{
            Server  = $env:COMPUTERNAME
            Action  = 'Restart TermService'
            Status  = if ($svc) { $svc.Status.ToString() } else { 'Unknown' }
            Error   = ''
        }
    }
    catch {
        [pscustomobject]@{
            Server  = $env:COMPUTERNAME
            Action  = 'Restart TermService'
            Status  = 'FAILED'
            Error   = $_.Exception.Message
        }
    }
}

# ────────────────────────────────────────────────────────────────────────────
#  ACTION RUNNERS
# ────────────────────────────────────────────────────────────────────────────

function Invoke-Audit {
    param([string[]]$Servers, [pscredential]$Cred)

    Write-Host "`n  Auditing $($Servers.Count) server(s)..." -ForegroundColor Cyan
    $results = [System.Collections.Generic.List[object]]::new()
    $i = 0

    foreach ($srv in $Servers) {
        $i++
        Write-ServerHeader -Server $srv -Index $i -Total $Servers.Count
        Write-Host "    Connecting via WinRM..." -NoNewline

        try {
            $r = Invoke-Command -ComputerName $srv -Credential $Cred `
                                -SessionOption $script:SessionOpt `
                                -ScriptBlock $script:AuditBlock
            Write-Host " OK" -ForegroundColor Green

            # Safe numeric comparison — GraceDaysLeft is int on success, null on error
            $days      = $r.GraceDaysLeft -as [int]
            $daysColor = if ($null -eq $days)  { 'Gray' }
                         elseif ($days -eq 0)  { 'Red' }
                         elseif ($days -lt 30) { 'Red' }
                         elseif ($days -lt 60) { 'Yellow' }
                         else                  { 'Green' }
            $daysText  = if ($null -eq $days) { 'N/A' } else { "$days days" }

            Write-Host "    Grace Days Left   : " -NoNewline -ForegroundColor DarkGray
            Write-Host $daysText -ForegroundColor $daysColor
            Write-Host "    Licensing Mode    : $($r.LicensingMode)"    -ForegroundColor Gray
            Write-Host "    License Servers   : $($r.LicenseServers)"   -ForegroundColor Gray
            Write-Host "    TermService Status: $($r.TermServiceStatus)" -ForegroundColor Gray
            Write-Host "    RCM Key Owner     : $($r.RCMKeyOwner)"      -ForegroundColor Gray
            $results.Add($r)
        }
        catch {
            Write-Host " FAILED" -ForegroundColor Red
            Write-Host "    WinRM Error: $($_.Exception.Message)" -ForegroundColor Red
            $results.Add([pscustomobject]@{
                Server = $srv; GraceDaysLeft = $null; LicensingMode = 'N/A'
                LicenseServers = 'N/A'; TermServiceStatus = 'N/A'
                RCMKeyOwner = 'N/A'; Status = 'WinRM_ERROR'; Error = $_.Exception.Message
            })
        }
    }

    Write-Host ""
    Show-WhatNext -After 'Audit' -Results $results
}

function Invoke-Perms {
    param([string[]]$Servers, [pscredential]$Cred)

    $proceed = Show-ConfirmPopup `
        -Title "Confirm: Take Ownership + Full Control" `
        -ActionLines @(
            "1. Compile P/Invoke helper on remote server",
            "2. Enable SeTakeOwnershipPrivilege (with error check)",
            "3. Enable SeRestorePrivilege (with error check)",
            "4. Open RCM key with TakeOwnership rights",
            "5. Change RCM key owner to: $($Cred.UserName)",
            "6. Re-open with ChangePermissions rights",
            "7. Grant Full Control to: $($Cred.UserName)",
            "",
            "After this → use Option 3 (Delete) or Option 5 (Full Fix)"
        ) `
        -Servers $Servers

    if (-not $proceed) { Write-Host "  Cancelled." -ForegroundColor Yellow; return }

    $permBlock = Build-PermScript -PrivCode $script:PrivilegeCode -SubKey $RCM_SUBKEY
    $results   = [System.Collections.Generic.List[object]]::new()
    $i = 0

    foreach ($srv in $Servers) {
        $i++
        Write-ServerHeader -Server $srv -Index $i -Total $Servers.Count
        Write-Host "    Setting ownership and permissions..." -NoNewline

        try {
            $r = Invoke-Command -ComputerName $srv -Credential $Cred `
                                -SessionOption $script:SessionOpt `
                                -ScriptBlock $permBlock `
                                -ArgumentList $script:PrivilegeCode, $RCM_SUBKEY

            if ($r.Status -eq 'SUCCESS') {
                Write-Host " SUCCESS" -ForegroundColor Green
                Write-Host "    Owner : $($r.Owner)" -ForegroundColor Gray
                Write-Host "    Key   : $($r.KeyPath)" -ForegroundColor Gray
            }
            else {
                Write-Host " FAILED" -ForegroundColor Red
                Write-Host "    Error : $($r.Error)" -ForegroundColor Red
            }
            $results.Add($r)
        }
        catch {
            Write-Host " WinRM ERROR" -ForegroundColor Red
            Write-Host "    $($_.Exception.Message)" -ForegroundColor Red
            $results.Add([pscustomobject]@{
                Server = $srv; Action = 'TakeOwnership + FullControl'
                Status = 'WinRM_ERROR'; Error = $_.Exception.Message
            })
        }
    }

    Show-WhatNext -After 'Perms' -Results $results
}

function Invoke-Delete {
    param([string[]]$Servers, [pscredential]$Cred)

    $proceed = Show-ConfirmPopup `
        -Title "Confirm: Delete GracePeriod Key" `
        -ActionLines @(
            "1. Connect to each server via WinRM",
            "2. Check if GracePeriod key exists at:",
            "     $GRACE_DISPLAY_PATH",
            "3. Delete GracePeriod key + all values (Remove-Item -Recurse -Force)",
            "",
            "IMPORTANT: Run Option 2 (Perms) first if you have not already.",
            "Deletion will fail with Access Denied without Full Control."
        ) `
        -Servers $Servers

    if (-not $proceed) { Write-Host "  Cancelled." -ForegroundColor Yellow; return }

    $results = [System.Collections.Generic.List[object]]::new()
    $i = 0

    foreach ($srv in $Servers) {
        $i++
        Write-ServerHeader -Server $srv -Index $i -Total $Servers.Count
        Write-Host "    Deleting GracePeriod key..." -NoNewline

        try {
            $r = Invoke-Command -ComputerName $srv -Credential $Cred `
                                -SessionOption $script:SessionOpt `
                                -ScriptBlock $script:DeleteBlock

            switch ($r.Status) {
                'DELETED'   { Write-Host " DELETED"                   -ForegroundColor Green  }
                'NOT_FOUND' { Write-Host " NOT FOUND (already gone)"  -ForegroundColor Yellow }
                default     { Write-Host " FAILED: $($r.Error)"       -ForegroundColor Red    }
            }
            $results.Add($r)
        }
        catch {
            Write-Host " WinRM ERROR" -ForegroundColor Red
            Write-Host "    $($_.Exception.Message)" -ForegroundColor Red
            $results.Add([pscustomobject]@{
                Server = $srv; Action = 'Delete GracePeriod'
                KeyPath = $GRACE_DISPLAY_PATH; Status = 'WinRM_ERROR'
                Error = $_.Exception.Message
            })
        }
    }

    Show-WhatNext -After 'Delete' -Results $results
}

function Invoke-Restart {
    param([string[]]$Servers, [pscredential]$Cred)

    $proceed = Show-ConfirmPopup `
        -Title "Confirm: Restart TermService" `
        -ActionLines @(
            "1. Restart Remote Desktop Services (TermService) on each server",
            "   Service Name : TermService",
            "   Display Name : Remote Desktop Services",
            "",
            "Active RDP sessions will be disconnected during restart.",
            "Script waits up to 30 seconds for service to reach Running state."
        ) `
        -Servers $Servers

    if (-not $proceed) { Write-Host "  Cancelled." -ForegroundColor Yellow; return }

    $results = [System.Collections.Generic.List[object]]::new()
    $i = 0

    foreach ($srv in $Servers) {
        $i++
        Write-ServerHeader -Server $srv -Index $i -Total $Servers.Count
        Write-Host "    Restarting TermService (waiting up to 30s)..." -NoNewline

        try {
            $r = Invoke-Command -ComputerName $srv -Credential $Cred `
                                -SessionOption $script:SessionOpt `
                                -ScriptBlock $script:RestartBlock

            $color = if ($r.Status -eq 'Running') { 'Green' } else { 'Yellow' }
            Write-Host " $($r.Status)" -ForegroundColor $color
            $results.Add($r)
        }
        catch {
            Write-Host " WinRM ERROR" -ForegroundColor Red
            Write-Host "    $($_.Exception.Message)" -ForegroundColor Red
            $results.Add([pscustomobject]@{
                Server = $srv; Action = 'Restart TermService'
                Status = 'WinRM_ERROR'; Error = $_.Exception.Message
            })
        }
    }

    Show-WhatNext -After 'Restart' -Results $results
}

function Invoke-FullFix {
    param([string[]]$Servers, [pscredential]$Cred)

    $proceed = Show-ConfirmPopup `
        -Title "Confirm: Full RDS Fix (Perms + Delete + Restart)" `
        -ActionLines @(
            "STEP 1 — PERMISSIONS (RCM key):",
            "  • Enable SeTakeOwnershipPrivilege + SeRestorePrivilege",
            "  • Change RCM key owner to: $($Cred.UserName)",
            "  • Grant Full Control to: $($Cred.UserName)",
            "  Path: $RCM_DISPLAY_PATH",
            "",
            "STEP 2 — DELETE GRACEPERIOD KEY:",
            "  Path: $GRACE_DISPLAY_PATH",
            "",
            "STEP 3 — RESTART REMOTE DESKTOP SERVICES:",
            "  • Restart TermService (waits up to 30s for Running state)",
            "  • RDP will be available again after restart",
            "",
            "All steps run remotely via WinRM — no vCenter login required.",
            "Steps 2 and 3 are skipped per-server if Step 1 fails."
        ) `
        -Servers $Servers

    if (-not $proceed) { Write-Host "  Cancelled." -ForegroundColor Yellow; return }

    $permBlock  = Build-PermScript -PrivCode $script:PrivilegeCode -SubKey $RCM_SUBKEY
    $allResults = [System.Collections.Generic.List[object]]::new()
    $i = 0

    foreach ($srv in $Servers) {
        $i++
        Write-ServerHeader -Server $srv -Index $i -Total $Servers.Count

        # ── Step 1: Permissions ──────────────────────────────────────────
        Write-Host "    [1/3] Taking ownership + granting Full Control..." -NoNewline
        $permOk = $false
        try {
            $rp = Invoke-Command -ComputerName $srv -Credential $Cred `
                                 -SessionOption $script:SessionOpt `
                                 -ScriptBlock $permBlock `
                                 -ArgumentList $script:PrivilegeCode, $RCM_SUBKEY

            if ($rp.Status -eq 'SUCCESS') {
                Write-Host " OK" -ForegroundColor Green
                Write-Host "         Owner: $($rp.Owner)" -ForegroundColor Gray
                $permOk = $true
            }
            else {
                Write-Host " FAILED: $($rp.Error)" -ForegroundColor Red
            }
            $allResults.Add($rp)
        }
        catch {
            Write-Host " WinRM ERROR" -ForegroundColor Red
            Write-Host "         $($_.Exception.Message)" -ForegroundColor Red
            $allResults.Add([pscustomobject]@{
                Server = $srv; Action = 'TakeOwnership + FullControl'
                Status = 'WinRM_ERROR'; Error = $_.Exception.Message
            })
        }

        # ── Steps 2 + 3 are skipped if Step 1 failed ────────────────────
        if (-not $permOk) {
            Write-Host "    [2/3] Skipped — permissions step failed" -ForegroundColor Yellow
            Write-Host "    [3/3] Skipped — permissions step failed" -ForegroundColor Yellow
            $allResults.Add([pscustomobject]@{ Server=$srv; Action='Delete GracePeriod'; Status='SKIPPED'; Error='Perms failed' })
            $allResults.Add([pscustomobject]@{ Server=$srv; Action='Restart TermService'; Status='SKIPPED'; Error='Perms failed' })
            continue
        }

        # ── Step 2: Delete GracePeriod ───────────────────────────────────
        Write-Host "    [2/3] Deleting GracePeriod key..." -NoNewline
        try {
            $rd = Invoke-Command -ComputerName $srv -Credential $Cred `
                                 -SessionOption $script:SessionOpt `
                                 -ScriptBlock $script:DeleteBlock

            switch ($rd.Status) {
                'DELETED'   { Write-Host " DELETED"                  -ForegroundColor Green  }
                'NOT_FOUND' { Write-Host " NOT FOUND (already gone)" -ForegroundColor Yellow }
                default     { Write-Host " FAILED: $($rd.Error)"     -ForegroundColor Red    }
            }
            $allResults.Add($rd)
        }
        catch {
            Write-Host " WinRM ERROR" -ForegroundColor Red
            Write-Host "         $($_.Exception.Message)" -ForegroundColor Red
            $allResults.Add([pscustomobject]@{
                Server = $srv; Action = 'Delete GracePeriod'
                Status = 'WinRM_ERROR'; Error = $_.Exception.Message
            })
        }

        # ── Step 3: Restart TermService ──────────────────────────────────
        Write-Host "    [3/3] Restarting TermService (up to 30s)..." -NoNewline
        try {
            $rr = Invoke-Command -ComputerName $srv -Credential $Cred `
                                 -SessionOption $script:SessionOpt `
                                 -ScriptBlock $script:RestartBlock

            $color = if ($rr.Status -eq 'Running') { 'Green' } else { 'Yellow' }
            Write-Host " $($rr.Status)" -ForegroundColor $color
            $allResults.Add($rr)
        }
        catch {
            Write-Host " WinRM ERROR" -ForegroundColor Red
            Write-Host "         $($_.Exception.Message)" -ForegroundColor Red
            $allResults.Add([pscustomobject]@{
                Server = $srv; Action = 'Restart TermService'
                Status = 'WinRM_ERROR'; Error = $_.Exception.Message
            })
        }
    }

    # ── Summary popup with per-server per-step status ────────────────────
    $summaryLines = @("FULL FIX RESULTS", "═══════════════════════════════════", "")
    foreach ($srv in $Servers) {
        $rPerms   = $allResults | Where-Object { $_.Server -eq $srv -and $_.Action -like '*Owner*'       } | Select-Object -First 1
        $rDelete  = $allResults | Where-Object { $_.Server -eq $srv -and $_.Action -like '*Grace*'       } | Select-Object -First 1
        $rRestart = $allResults | Where-Object { $_.Server -eq $srv -and $_.Action -like '*TermService*' } | Select-Object -First 1

        $pStat = if ($rPerms)   { $rPerms.Status }   else { 'NO_RESULT' }
        $dStat = if ($rDelete)  { $rDelete.Status }  else { 'NO_RESULT' }
        $rStat = if ($rRestart) { $rRestart.Status } else { 'NO_RESULT' }

        $summaryLines += "SERVER: $srv"
        $summaryLines += "  [1] Perms   : $pStat$(if($rPerms   -and $rPerms.Error)  {" — $($rPerms.Error)"})"
        $summaryLines += "  [2] Delete  : $dStat$(if($rDelete  -and $rDelete.Error) {" — $($rDelete.Error)"})"
        $summaryLines += "  [3] Restart : $rStat$(if($rRestart -and $rRestart.Error){" — $($rRestart.Error)"})"
        $summaryLines += ""
    }
    $summaryLines += "═══════════════════════════════════"
    Show-InfoPopup -Title "Full Fix Complete — $($Servers.Count) server(s)" -Message ($summaryLines -join "`n")

    # What Next popup
    Show-WhatNext -After 'FullFix' -Results $allResults
}

function Invoke-RDSLicensing {
    param([string[]]$Servers, [pscredential]$Cred)

    # ── Step 1: Ask for license server name ──────────────────────────────
    $licServer = [Microsoft.VisualBasic.Interaction]::InputBox(
        "Enter the RDS License Server hostname or IP address.`n`nExample: RDLIC01  or  rdlic.domain.com`n`nLeave blank to cancel.",
        "RDS License Server",
        ""
    )
    if ([string]::IsNullOrWhiteSpace($licServer)) {
        Write-Host "  Cancelled — no license server entered." -ForegroundColor Yellow
        return
    }
    $licServer = $licServer.Trim()

    # ── Step 2: Ask for licensing mode ───────────────────────────────────
    $modeResult = [System.Windows.Forms.MessageBox]::Show(
        "Select the RDS Licensing Mode:`n`n" +
        "  YES  →  Per User  (most common — one CAL per user account)`n" +
        "  NO   →  Per Device  (one CAL per device/computer)`n`n" +
        "Which mode do you want to set?",
        "Licensing Mode",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Question
    )
    $licMode     = if ($modeResult -eq [System.Windows.Forms.DialogResult]::Yes) { 'PerUser' } else { 'PerDevice' }
    $licModeVal  = if ($licMode -eq 'PerUser') { 4 } else { 2 }
    $licModeText = if ($licMode -eq 'PerUser') { 'Per User (4)' } else { 'Per Device (2)' }

    # ── Step 3: Ask whether to restart TermService after ─────────────────
    $restartChoice = [System.Windows.Forms.MessageBox]::Show(
        "Restart Remote Desktop Services (TermService) after applying licensing settings?`n`n" +
        "YES — restart now (recommended — settings take full effect immediately)`n" +
        "NO  — apply settings only, restart manually later",
        "Restart TermService?",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Question
    )
    $doRestart = ($restartChoice -eq [System.Windows.Forms.DialogResult]::Yes)

    # ── Step 4: Confirmation popup ────────────────────────────────────────
    $proceed = Show-ConfirmPopup `
        -Title "Confirm: Configure RDS Licensing" `
        -ActionLines @(
            "1. Connect to each server via WinRM",
            "2. Set RDS licensing mode   : $licModeText",
            "3. Set RDS license server   : $licServer",
            "   (via Win32_TerminalServiceSetting CIM methods)",
            "",
            $(if ($doRestart) { "4. Restart TermService after applying settings" }
              else             { "4. Settings applied only — NO restart" }),
            "",
            "PRE-REQUISITE:",
            "  Your license server ($licServer) must be:",
            "  • Reachable from each target server (firewall / DNS)",
            "  • Activated in RD Licensing Manager",
            "  • Have $licMode RDS CALs installed"
        ) `
        -Servers $Servers

    if (-not $proceed) { Write-Host "  Cancelled." -ForegroundColor Yellow; return }

    # ── Step 5: Build remote script ───────────────────────────────────────
    $licScript = [scriptblock]::Create(@"
param([string]`$LicServer, [uint32]`$LicModeVal, [bool]`$DoRestart)
`$ErrorActionPreference = 'Stop'
try {
    `$ts = Get-CimInstance -Namespace root/cimv2/TerminalServices ``
                           -ClassName Win32_TerminalServiceSetting

    # Apply licensing mode
    `$modeResult = Invoke-CimMethod -InputObject `$ts ``
        -MethodName ChangeMode ``
        -Arguments @{ LicensingType = `$LicModeVal }
    if (`$modeResult.ReturnValue -ne 0) {
        throw "ChangeMode returned error code: `$(`$modeResult.ReturnValue)"
    }

    # Apply license server list
    `$lsResult = Invoke-CimMethod -InputObject `$ts ``
        -MethodName SetSpecifiedLicenseServerList ``
        -Arguments @{ SpecifiedLSList = [string[]]@(`$LicServer) }
    if (`$lsResult.ReturnValue -ne 0) {
        throw "SetSpecifiedLicenseServerList returned error code: `$(`$lsResult.ReturnValue)"
    }

    # Restart if requested
    if (`$DoRestart) {
        Restart-Service -Name TermService -Force
        `$deadline = (Get-Date).AddSeconds(30)
        `$svc = `$null
        do {
            Start-Sleep -Seconds 2
            `$svc = Get-Service -Name TermService -ErrorAction SilentlyContinue
        } while ((`$null -eq `$svc -or `$svc.Status -ne 'Running') -and (Get-Date) -lt `$deadline)
    }

    # Read back to verify
    `$ts2  = Get-CimInstance -Namespace root/cimv2/TerminalServices ``
                              -ClassName Win32_TerminalServiceSetting
    `$ls2  = Invoke-CimMethod -InputObject `$ts2 -MethodName GetSpecifiedLicenseServerList
    `$svc2 = Get-Service -Name TermService -ErrorAction SilentlyContinue

    [pscustomobject]@{
        Server              = `$env:COMPUTERNAME
        Action              = 'Configure RDS Licensing'
        LicensingModeSet    = `$ts2.LicensingDescription
        LicenseServerSet    = if (`$ls2.SpecifiedLSList) { `$ls2.SpecifiedLSList -join ', ' } else { 'None' }
        TermServiceStatus   = if (`$svc2) { `$svc2.Status.ToString() } else { 'Unknown' }
        Status              = 'CONFIGURED'
        Error               = ''
    }
}
catch {
    [pscustomobject]@{
        Server              = `$env:COMPUTERNAME
        Action              = 'Configure RDS Licensing'
        LicensingModeSet    = 'N/A'
        LicenseServerSet    = 'N/A'
        TermServiceStatus   = 'N/A'
        Status              = 'FAILED'
        Error               = `$_.Exception.Message
    }
}
"@)

    # ── Step 6: Run per server ────────────────────────────────────────────
    $results = [System.Collections.Generic.List[object]]::new()
    $i = 0

    foreach ($srv in $Servers) {
        $i++
        Write-ServerHeader -Server $srv -Index $i -Total $Servers.Count
        Write-Host "    Configuring RDS licensing..." -NoNewline

        try {
            $r = Invoke-Command -ComputerName $srv -Credential $Cred `
                                -SessionOption $script:SessionOpt `
                                -ScriptBlock $licScript `
                                -ArgumentList $licServer, ([uint32]$licModeVal), ([bool]$doRestart)

            if ($r.Status -eq 'CONFIGURED') {
                Write-Host " CONFIGURED" -ForegroundColor Green
                Write-Host "    Mode   : $($r.LicensingModeSet)"  -ForegroundColor Gray
                Write-Host "    Server : $($r.LicenseServerSet)"  -ForegroundColor Gray
                Write-Host "    Service: $($r.TermServiceStatus)" -ForegroundColor Gray
            }
            else {
                Write-Host " FAILED: $($r.Error)" -ForegroundColor Red
            }
            $results.Add($r)
        }
        catch {
            Write-Host " WinRM ERROR" -ForegroundColor Red
            Write-Host "    $($_.Exception.Message)" -ForegroundColor Red
            $results.Add([pscustomobject]@{
                Server = $srv; Action = 'Configure RDS Licensing'
                Status = 'WinRM_ERROR'; Error = $_.Exception.Message
            })
        }
    }

    # ── Summary popup ─────────────────────────────────────────────────────
    $summaryLines = @("RDS LICENSING CONFIGURATION RESULTS", "═══════════════════════════════════", "")
    foreach ($r in $results) {
        $summaryLines += "SERVER: $($r.Server)"
        $summaryLines += "  Status : $($r.Status)"
        if ($r.Status -eq 'CONFIGURED') {
            $summaryLines += "  Mode   : $($r.LicensingModeSet)"
            $summaryLines += "  Server : $($r.LicenseServerSet)"
            $summaryLines += "  Service: $($r.TermServiceStatus)"
        }
        elseif ($r.Error) {
            $summaryLines += "  Error  : $($r.Error)"
        }
        $summaryLines += ""
    }
    $summaryLines += "═══════════════════════════════════"
    Show-InfoPopup -Title "RDS Licensing Complete — $($Servers.Count) server(s)" `
                   -Message ($summaryLines -join "`n")

    Show-WhatNext -After 'RDSLicense' -Results $results
}

# ────────────────────────────────────────────────────────────────────────────
#  MAIN
# ────────────────────────────────────────────────────────────────────────────

Write-Banner

$servers = Get-TargetServers
Write-Host "`n  Servers resolved: $($servers.Count)" -ForegroundColor DarkCyan
$servers | ForEach-Object { Write-Host "    $_" -ForegroundColor White }

Write-Host ""
Write-Host "  Enter admin credentials for WinRM access to target servers." -ForegroundColor DarkCyan
$cred = Get-Credential -Message "Admin credentials for: $($servers -join ', ')"

do {
    Show-Menu -Servers $servers -CredUser $cred.UserName
    $choice = Read-Host "`n  Select option"

    switch ($choice.Trim()) {
        '1' { Invoke-Audit        -Servers $servers -Cred $cred }
        '2' { Invoke-Perms        -Servers $servers -Cred $cred }
        '3' { Invoke-Delete       -Servers $servers -Cred $cred }
        '4' { Invoke-Restart      -Servers $servers -Cred $cred }
        '5' { Invoke-FullFix      -Servers $servers -Cred $cred }
        '6' { Invoke-RDSLicensing -Servers $servers -Cred $cred }
        '7' { Write-Host "`n  Goodbye." -ForegroundColor DarkGray }
        default { Write-Host "  Invalid option. Enter 1-7." -ForegroundColor Red }
    }

} while ($choice.Trim() -ne '7')

Stop-Transcript | Out-Null
