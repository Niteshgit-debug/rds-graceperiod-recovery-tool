#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RDP Fix Utility  —  self-contained GUI
========================================
Double-click this file on the jump server.
No console window.  No separate file needed.

Requirements:
    pip install pywinrm
    Python 3.8+  (tkinter is included in standard CPython on Windows)
"""
from __future__ import annotations

# ── stdlib ──────────────────────────────────────────────────────────────────
import datetime as _dt
import json
import logging
import os
import queue
import sys
import threading
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

# ── tkinter ─────────────────────────────────────────────────────────────────
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, simpledialog, ttk

# ── pywinrm (checked at connection time, not at import) ─────────────────────
try:
    import winrm          # type: ignore
    _WINRM_ERR: Optional[Exception] = None
except Exception as exc:
    winrm      = None     # type: ignore
    _WINRM_ERR = exc


# ════════════════════════════════════════════════════════════════════════════
# 1.  Registry path constants & colour palette
# ════════════════════════════════════════════════════════════════════════════

RCM_DISPLAY_PATH   = r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server\RCM"
GRACE_DISPLAY_PATH = r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server\RCM\GracePeriod"
RCM_SUBKEY         = r"SYSTEM\CurrentControlSet\Control\Terminal Server\RCM"

# Persian Green palette
PERSIAN_GREEN = "#00A693"
PG_DARK       = "#007D6F"
PG_DARKER     = "#005F52"
PG_LIGHT      = "#E8F8F6"

# Default domain — change to match your Active Directory domain
DEFAULT_DOMAIN = "corp.example.local"

_MENU_LABELS = {
    "1": "Review",
    "2": "Permission to RCM folder",
    "3": "Backup GracePeriod",
    "4": "Delete GracePeriod folder",
    "5": "Restart RDS service",
    "6": "Fix RDP",
    "7": "Exit",
}
_OK_STATUSES = {"OK", "SUCCESS", "DELETED", "NOT_FOUND", "Running", "CONFIGURED"}

# Confirm-dialog body text — {user} replaced at call time
_CONFIRM_PERMS = (
    "Enable SeTakeOwnershipPrivilege + SeRestorePrivilege\n"
    "Change RCM key owner to : {user}\n"
    "Grant Full Control to   : {user}"
)
_CONFIRM_BACKUP = (
    f"Backup the GracePeriod registry key on each server.\n\n"
    f"Key path:\n{GRACE_DISPLAY_PATH}"
)
_CONFIRM_DELETE = (
    f"Delete the GracePeriod registry key on each server.\n\n"
    f"Full registry path:\n{GRACE_DISPLAY_PATH}\n\n"
    "Requires Full Control — run 'Permission to RCM folder' first if not already done.\n"
    "It is strongly recommended to run 'Backup GracePeriod' before deleting."
)
_CONFIRM_RESTART = (
    "Restart Remote Desktop Services (TermService) on each server.\n\n"
    "This service allows users to connect interactively to a remote computer.\n"
    "Remote Desktop and Remote Desktop Session Host Server depend on it.\n"
    "To prevent remote use of a machine, clear the checkboxes on the Remote\n"
    "tab in System Properties.\n\n"
    "Active RDP sessions will be disconnected during restart."
)
_CONFIRM_FIX_RDP = (
    f"Registry key: {GRACE_DISPLAY_PATH}\n\n"
    "STEP 1  Take ownership + Full Control on RCM key\n"
    "         Owner / permissions granted to: {{user}}\n\n"
    "STEP 2  Backup GracePeriod registry key to provided destination\n\n"
    "STEP 3  Delete GracePeriod registry key\n\n"
    "STEP 4  Restart Remote Desktop Services (TermService)\n"
    "         Active RDP sessions will be disconnected."
)


# ════════════════════════════════════════════════════════════════════════════
# 2.  Remote PowerShell scripts
# ════════════════════════════════════════════════════════════════════════════

PRIVILEGE_CODE = r'''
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

        if (!OpenProcessToken(hproc, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, ref htok))
            throw new Win32Exception(Marshal.GetLastWin32Error(),
                "OpenProcessToken failed for privilege: " + privilege);

        tp.Count = 1;
        tp.Luid  = 0;
        tp.Attr  = SE_PRIVILEGE_ENABLED;

        if (!LookupPrivilegeValue(null, privilege, ref tp.Luid))
            throw new Win32Exception(Marshal.GetLastWin32Error(),
                "LookupPrivilegeValue failed for: " + privilege);

        AdjustTokenPrivileges(htok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);

        int err = Marshal.GetLastWin32Error();
        if (err == ERROR_NOT_ALL_ASSIGNED)
            throw new InvalidOperationException(
                "Privilege not present in token (account may not be a local admin): " + privilege);
    }
}
'''.strip()

AUDIT_SCRIPT = r'''
$ErrorActionPreference = 'Stop'
try {
    $ts    = Get-CimInstance -Namespace root/cimv2/TerminalServices -ClassName Win32_TerminalServiceSetting
    $grace = Invoke-CimMethod -InputObject $ts -MethodName GetGracePeriodDays
    $ls    = Invoke-CimMethod -InputObject $ts -MethodName GetSpecifiedLicenseServerList
    $svc   = Get-Service -Name TermService -ErrorAction SilentlyContinue

    try {
        $acl   = Get-Acl -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\RCM'
        $owner = $acl.Owner
    }
    catch { $owner = 'Unable to read (access denied)' }

    [pscustomobject]@{
        Server            = $env:COMPUTERNAME
        GraceDaysLeft     = $grace.DaysLeft
        LicensingMode     = $ts.LicensingDescription
        LicenseServers    = if ($ls.SpecifiedLSList) { $ls.SpecifiedLSList -join ', ' } else { 'Not configured' }
        TermServiceStatus = if ($svc) { $svc.Status.ToString() } else { 'Not Found' }
        RCMKeyOwner       = $owner
        Status            = 'OK'
        Error             = ''
    } | ConvertTo-Json -Compress -Depth 5
}
catch {
    [pscustomobject]@{
        Server            = $env:COMPUTERNAME
        GraceDaysLeft     = $null
        LicensingMode     = 'N/A'
        LicenseServers    = 'N/A'
        TermServiceStatus = 'N/A'
        RCMKeyOwner       = 'N/A'
        Status            = 'ERROR'
        Error             = $_.Exception.Message
    } | ConvertTo-Json -Compress -Depth 5
}
'''.strip()

BACKUP_SCRIPT_TEMPLATE = r'''
$ErrorActionPreference = 'Stop'
$gracePath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\RCM\GracePeriod'
$regPath   = 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server\RCM\GracePeriod'
$backupDest = '__BACKUP_DEST__'
try {
    if (Test-Path -Path $gracePath) {
        $null = New-Item -ItemType Directory -Path $backupDest -Force -ErrorAction Stop
        $timestamp  = Get-Date -Format 'yyyyMMdd_HHmmss'
        $backupFile = Join-Path $backupDest "GracePeriod_$($env:COMPUTERNAME)_$timestamp.reg"
        $out = & reg export $regPath $backupFile /y 2>&1
        if ($LASTEXITCODE -ne 0) { throw "reg export failed: $out" }
        [pscustomobject]@{
            Server     = $env:COMPUTERNAME; Action = 'Backup GracePeriod'
            BackupFile = $backupFile;       Status = 'SUCCESS'; Error = ''
        } | ConvertTo-Json -Compress -Depth 5
    } else {
        [pscustomobject]@{
            Server     = $env:COMPUTERNAME; Action = 'Backup GracePeriod'
            BackupFile = '';                Status = 'NOT_FOUND'
            Error      = 'GracePeriod key not present - nothing to back up'
        } | ConvertTo-Json -Compress -Depth 5
    }
}
catch {
    [pscustomobject]@{
        Server     = $env:COMPUTERNAME; Action = 'Backup GracePeriod'
        BackupFile = '';                Status = 'FAILED'; Error = $_.Exception.Message
    } | ConvertTo-Json -Compress -Depth 5
}
'''.strip()

DELETE_SCRIPT = r'''
$ErrorActionPreference = 'Stop'
$gracePath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\RCM\GracePeriod'
try {
    if (Test-Path -Path $gracePath) {
        Remove-Item -Path $gracePath -Recurse -Force
        [pscustomobject]@{
            Server  = $env:COMPUTERNAME; Action = 'Delete GracePeriod'
            KeyPath = $gracePath;        Status = 'DELETED';  Error = ''
        } | ConvertTo-Json -Compress -Depth 5
    } else {
        [pscustomobject]@{
            Server  = $env:COMPUTERNAME; Action = 'Delete GracePeriod'
            KeyPath = $gracePath;        Status = 'NOT_FOUND'
            Error   = 'GracePeriod key not present - may already have been deleted'
        } | ConvertTo-Json -Compress -Depth 5
    }
}
catch {
    [pscustomobject]@{
        Server  = $env:COMPUTERNAME; Action = 'Delete GracePeriod'
        KeyPath = $gracePath;        Status = 'FAILED';  Error = $_.Exception.Message
    } | ConvertTo-Json -Compress -Depth 5
}
'''.strip()

RESTART_SCRIPT = r'''
$ErrorActionPreference = 'Stop'
try {
    Restart-Service -Name TermService -Force
    $deadline = (Get-Date).AddSeconds(30)
    $svc = $null
    do {
        Start-Sleep -Seconds 2
        $svc = Get-Service -Name TermService -ErrorAction SilentlyContinue
    } while (($null -eq $svc -or $svc.Status -ne 'Running') -and (Get-Date) -lt $deadline)

    [pscustomobject]@{
        Server = $env:COMPUTERNAME; Action = 'Restart TermService'
        Status = if ($svc) { $svc.Status.ToString() } else { 'Unknown' }; Error = ''
    } | ConvertTo-Json -Compress -Depth 5
}
catch {
    [pscustomobject]@{
        Server = $env:COMPUTERNAME; Action = 'Restart TermService'
        Status = 'FAILED';          Error  = $_.Exception.Message
    } | ConvertTo-Json -Compress -Depth 5
}
'''.strip()


# ════════════════════════════════════════════════════════════════════════════
# 3.  Core WinRM / remote execution helpers
# ════════════════════════════════════════════════════════════════════════════

# Module-level abort event — set by GUI Abort button, checked in each server loop
_abort_evt: threading.Event = threading.Event()

# Patched by the GUI to redirect output to the log panel.
def _console(msg: str = "") -> None:
    print(msg, flush=True)
    logging.info(msg)


def _ensure_winrm() -> None:
    if winrm is None:
        raise RuntimeError(f"pywinrm is required but could not be imported: {_WINRM_ERR}")


def _normalize_json(raw: str) -> Dict[str, Any]:
    raw = raw.strip()
    if not raw:
        raise RuntimeError("Remote script returned no output")
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Remote output was not valid JSON: {raw[:300]}") from exc
    if isinstance(obj, list):
        if len(obj) == 1:
            return obj[0]
        raise RuntimeError(f"Expected one object, got list: {obj}")
    return obj


def _run_remote_ps(server: str, username: str, password: str, script: str) -> Dict[str, Any]:
    session = winrm.Session(
        server, auth=(username, password), transport="ntlm",
        server_cert_validation="ignore", read_timeout_sec=45, operation_timeout_sec=30,
    )
    result = session.run_ps(script)
    stdout = result.std_out.decode("utf-8", errors="replace") if result.std_out else ""
    stderr = result.std_err.decode("utf-8", errors="replace") if result.std_err else ""

    if result.status_code != 0 and not stdout.strip():
        raise RuntimeError(stderr.strip() or f"Remote PowerShell failed (code {result.status_code})")
    if stderr.strip() and not stdout.strip():
        raise RuntimeError(stderr.strip())

    return _normalize_json(stdout)


def _build_perm_script() -> str:
    template = f'''
$ErrorActionPreference = 'Stop'
try {{
    if (-not ([System.Management.Automation.PSTypeName]'TokenPrivilege').Type) {{
        Add-Type -TypeDefinition @'
__PRIVCODE__
'@
    }}
    [TokenPrivilege]::Enable('SeTakeOwnershipPrivilege')
    [TokenPrivilege]::Enable('SeRestorePrivilege')
    $identity = [System.Security.Principal.NTAccount]"$env:USERDOMAIN\\$env:USERNAME"

    $regKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
        '__SUBKEY__',
        [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
        [System.Security.AccessControl.RegistryRights]::TakeOwnership)
    if (-not $regKey) {{ throw 'Cannot open RCM key with TakeOwnership rights' }}
    $acl = $regKey.GetAccessControl([System.Security.AccessControl.AccessControlSections]::None)
    $acl.SetOwner($identity)
    $regKey.SetAccessControl($acl)
    $regKey.Close()

    $regKey2 = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
        '__SUBKEY__',
        [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
        [System.Security.AccessControl.RegistryRights]::ChangePermissions)
    if (-not $regKey2) {{ throw 'Cannot open RCM key with ChangePermissions rights after ownership change' }}
    $acl2 = $regKey2.GetAccessControl()
    $rule  = New-Object System.Security.AccessControl.RegistryAccessRule(
        $identity,
        [System.Security.AccessControl.RegistryRights]::FullControl,
        [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',
        [System.Security.AccessControl.PropagationFlags]::None,
        [System.Security.AccessControl.AccessControlType]::Allow)
    $acl2.SetAccessRule($rule)
    $regKey2.SetAccessControl($acl2)
    $regKey2.Close()

    [pscustomobject]@{{
        Server  = $env:COMPUTERNAME; Action = 'TakeOwnership + FullControl'
        Owner   = $identity.Value;   KeyPath = "HKEY_LOCAL_MACHINE\\__SUBKEY__"
        Status  = 'SUCCESS';         Error = ''
    }} | ConvertTo-Json -Compress -Depth 5
}}
catch {{
    [pscustomobject]@{{
        Server  = $env:COMPUTERNAME; Action = 'TakeOwnership + FullControl'
        Owner   = '';                KeyPath = "HKEY_LOCAL_MACHINE\\__SUBKEY__"
        Status  = 'FAILED';         Error   = $_.Exception.Message
    }} | ConvertTo-Json -Compress -Depth 5
}}
'''
    return template.replace("__PRIVCODE__", PRIVILEGE_CODE).replace("__SUBKEY__", RCM_SUBKEY)


def _build_backup_script(backup_dest: str) -> str:
    return BACKUP_SCRIPT_TEMPLATE.replace("__BACKUP_DEST__", backup_dest.replace("'", "''"))


# ════════════════════════════════════════════════════════════════════════════
# 4.  "What to do next" advisory helpers
# ════════════════════════════════════════════════════════════════════════════

def show_info_popup(title: str, message: str) -> None:
    """Overridden by the GUI to write to the log panel instead of a dialog."""
    print(f"[{title}]\n{message}")


def show_confirm_popup(title: str, action_lines: Sequence[str], servers: Sequence[str]) -> bool:
    """Overridden by the GUI — confirmation is the button click itself."""
    return True


def _lines_for_audit(results: Sequence[Dict[str, Any]]) -> List[str]:
    opt      = _MENU_LABELS
    expired  = [r for r in results if int(r.get("GraceDaysLeft") or 0) == 0]
    critical = [r for r in results if 0 < int(r.get("GraceDaysLeft") or 0) < 30]
    ok       = [r for r in results if int(r.get("GraceDaysLeft") or 0) >= 30]

    lines: List[str] = [f"WHAT TO DO NEXT - after {opt['1']}:", "=" * 38, ""]
    if expired:
        lines += ["*** GRACE EXPIRED - RDP broken on these servers:"]
        lines += [f"   - {r['Server']}" for r in expired]
        lines += [f"   -> Run '{opt['6']}' immediately to restore RDP.", ""]
    if critical:
        lines += ["!! CRITICAL - Grace period < 30 days:"]
        lines += [f"   - {r['Server']} - {r.get('GraceDaysLeft')} days left" for r in critical]
        lines += [f"   -> Run '{opt['6']}' before RDP breaks.", ""]
    if ok:
        lines += ["OK - Sufficient grace remaining:"]
        lines += [f"   - {r['Server']} - {r.get('GraceDaysLeft')} days left" for r in ok]
        lines += [""]
    lines += [
        "-" * 40,
        "RECOMMENDED SEQUENCE (if grace expired or critical):", "",
        f"  1. '{opt['2']}' — grant Full Control on RCM key",
        f"  2. '{opt['3']}' — back up GracePeriod before any changes",
        f"  3. '{opt['4']}' — delete the GracePeriod key",
        f"  4. '{opt['5']}' — restart Remote Desktop Services",
        f"  OR just run '{opt['6']}' to do all of the above in one step.",
    ]
    return lines


def _lines_for_perms(results: Sequence[Dict[str, Any]], all_success: bool) -> List[str]:
    opt   = _MENU_LABELS
    lines = [f"WHAT TO DO NEXT - after '{opt['2']}':", "=" * 38, ""]
    if all_success:
        lines += [
            "OK Full Control granted on RCM key.", "",
            "NEXT STEPS (choose one):",
            f"   -> '{opt['3']}' - Backup GracePeriod key first (recommended)",
            f"   -> '{opt['4']}' - Delete GracePeriod key (requires Full Control)",
            f"      Then run '{opt['5']}' to restart TermService", "",
            f"   -> '{opt['6']}' - Does Backup + Delete + Restart all in one shot", "",
            "GracePeriod key path:", f"   {GRACE_DISPLAY_PATH}",
        ]
    else:
        lines += [
            "WARNING: Some servers failed. Check errors above.", "",
            "COMMON CAUSES:",
            "   - Account is not a local Administrator on the target server",
            "   - WinRM session not running elevated (UAC)",
            "   - SeTakeOwnershipPrivilege not present in your token", "",
            "NEXT STEPS:",
            "   -> Verify your account has local admin rights on each server",
            f"   -> Re-run '{opt['2']}' with an account in local Administrators group",
            "   -> Check transcript for full error details:",
            f"      {LOG_PATH}",
        ]
    return lines


def _lines_for_backup(results: Sequence[Dict[str, Any]]) -> List[str]:
    opt       = _MENU_LABELS
    backed_up = [r for r in results if r.get("Status") == "SUCCESS"]
    not_found = [r for r in results if r.get("Status") == "NOT_FOUND"]
    failed    = [r for r in results if r.get("Status") not in {"SUCCESS", "NOT_FOUND"}]

    lines = [f"WHAT TO DO NEXT - after '{opt['3']}':", "=" * 38, ""]
    if backed_up:
        lines += ["OK GracePeriod key backed up on:"]
        for r in backed_up:
            lines.append(f"   - {r['Server']}  ->  {r.get('BackupFile')}")
        lines += ["", f"   -> You can now safely run '{opt['4']}' to delete the key",
                  f"      Then run '{opt['5']}' to restart TermService", ""]
    if not_found:
        lines += ["INFO GracePeriod key not found on (nothing to back up):"]
        lines += [f"   - {r['Server']}" for r in not_found]
        lines += [""]
    if failed:
        lines += ["FAILED Backup failed on:"]
        lines += [f"   - {r['Server']} - {r.get('Error', '')}" for r in failed]
        lines += ["", "   -> Check the backup destination path is accessible from each server",
                  "   -> Ensure the path exists or the account has rights to create it"]
    return lines


def _lines_for_delete(results: Sequence[Dict[str, Any]]) -> List[str]:
    opt       = _MENU_LABELS
    deleted   = [r for r in results if r.get("Status") == "DELETED"]
    not_found = [r for r in results if r.get("Status") == "NOT_FOUND"]
    failed    = [r for r in results if r.get("Status") not in {"DELETED", "NOT_FOUND"}]

    lines = [f"WHAT TO DO NEXT - after '{opt['4']}':", "=" * 38, ""]
    if deleted:
        lines += ["OK GracePeriod key deleted on:"]
        lines += [f"   - {r['Server']}" for r in deleted]
        lines += ["", f"   -> Run '{opt['5']}' to restart Remote Desktop Services",
                  "      RDP will be available again after restart", ""]
    if not_found:
        lines += ["INFO GracePeriod key already absent on:"]
        lines += [f"   - {r['Server']}" for r in not_found]
        lines += [f"   -> Still run '{opt['5']}' to refresh TermService", ""]
    if failed:
        lines += ["FAILED Deletion failed on:"]
        lines += [f"   - {r['Server']} - {r.get('Error', '')}" for r in failed]
        lines += ["", "   -> Most likely cause: Full Control not yet set on RCM key",
                  f"   -> Run '{opt['2']}' first, then retry '{opt['4']}'",
                  f"   -> Or run '{opt['6']}' which handles everything automatically"]
    return lines


def _lines_for_restart(results: Sequence[Dict[str, Any]]) -> List[str]:
    opt     = _MENU_LABELS
    running = [r for r in results if r.get("Status") == "Running"]
    not_run = [r for r in results if r.get("Status") != "Running"]

    lines = [f"WHAT TO DO NEXT - after '{opt['5']}':", "=" * 38, ""]
    if running:
        lines += ["OK TermService is Running on:"]
        lines += [f"   - {r['Server']}" for r in running]
        lines += ["", "   -> Try RDP now - it should work",
                  f"   -> Run '{opt['1']}' to confirm grace days have reset", ""]
    if not_run:
        lines += ["WARNING TermService may not be Running on:"]
        lines += [f"   - {r['Server']} - Status: {r.get('Status')}" for r in not_run]
        lines += ["", "   -> Wait 15-20 seconds and try RDP",
                  f"   -> Run '{opt['1']}' to check current TermService status"]
    lines += ["", "-" * 40,
              f"   -> Run '{opt['1']}' monthly to monitor grace days"]
    return lines


def _lines_for_fix_rdp(
    results: Sequence[Dict[str, Any]],
    all_success: bool,
    any_failed: List[Dict[str, Any]],
) -> List[str]:
    opt   = _MENU_LABELS
    lines = [f"WHAT TO DO NEXT - after '{opt['6']}':", "=" * 38, ""]
    if all_success:
        lines += [
            "OK All steps completed successfully.", "",
            "IMMEDIATE:",
            "   1. Try RDP to each server - should work now",
            f"   2. Run '{opt['1']}' to confirm grace days reset",
            "      Grace period resets to 120 days after deletion", "",
            "SHORT-TERM (this week) - verify the environment:",
            "   3. Do you have an RDS License Server configured?",
            "      - If YES  -> verify it is reachable (firewall, DNS)",
            "      - If NO   -> the grace period will count down again in ~120 days", "",
            f"   4. Set a monthly reminder to run '{opt['1']}' (Review)",
            "      to monitor grace days and catch issues early",
        ]
    else:
        lines += ["WARNING Some steps failed on one or more servers.", "", "FAILURES:"]
        for r in any_failed:
            lines.append(f"   [{r.get('Server')}] {r.get('Action')} - {r.get('Status')}")
            if r.get("Error"):
                lines.append(f"      Error: {r.get('Error')}")
        lines += ["", "NEXT STEPS:",
                  "   -> Check account has local admin rights on failed servers",
                  "   -> Verify WinRM: Test-WSMan -ComputerName <server>",
                  f"   -> Re-run '{opt['6']}' on the failed servers only",
                  f"   -> Check transcript: {LOG_PATH}"]
    return lines


def show_what_next(after: str, results: Sequence[Dict[str, Any]]) -> None:
    any_failed  = [r for r in results if str(r.get("Status", "")) not in _OK_STATUSES]
    all_success = not any_failed

    builders = {
        "Audit":   lambda: _lines_for_audit(results),
        "Perms":   lambda: _lines_for_perms(results, all_success),
        "Backup":  lambda: _lines_for_backup(results),
        "Delete":  lambda: _lines_for_delete(results),
        "Restart": lambda: _lines_for_restart(results),
        "FixRDP":  lambda: _lines_for_fix_rdp(results, all_success, any_failed),
    }
    builder = builders.get(after)
    if builder is not None:
        show_info_popup("What To Do Next", "\n".join(builder()))


# ════════════════════════════════════════════════════════════════════════════
# 5.  Remote operation invokers  (called from worker threads)
# ════════════════════════════════════════════════════════════════════════════

def _server_header(server: str, index: int, total: int) -> None:
    _console(f"\n  [{index}/{total}] {server}")
    _console("  " + "-" * 50)


def invoke_audit(servers: Sequence[str], cred: Dict[str, str]) -> None:
    _console(f"\n  Auditing {len(servers)} server(s)...")
    results: List[Dict[str, Any]] = []
    for i, srv in enumerate(servers, 1):
        _server_header(srv, i, len(servers))
        _console("    Connecting via WinRM...")
        try:
            r    = _run_remote_ps(srv, cred["username"], cred["password"], AUDIT_SCRIPT)
            days = r.get("GraceDaysLeft")
            days_text = "N/A" if days is None else f"{int(days)} days"
            _console(f"    Grace Days Left   : {days_text}")
            _console(f"    Licensing Mode    : {r.get('LicensingMode')}")
            _console(f"    License Servers   : {r.get('LicenseServers')}")
            _console(f"    TermService Status: {r.get('TermServiceStatus')}")
            _console(f"    RCM Key Owner     : {r.get('RCMKeyOwner')}")
            results.append(r)
        except Exception as exc:
            _console(f"    WinRM ERROR: {exc}")
            results.append({
                "Server": srv, "GraceDaysLeft": None, "LicensingMode": "N/A",
                "LicenseServers": "N/A", "TermServiceStatus": "N/A",
                "RCMKeyOwner": "N/A", "Status": "WinRM_ERROR", "Error": str(exc),
            })
        if _abort_evt.is_set():
            _console("  [Aborted by user]")
            break
    show_what_next("Audit", results)


def invoke_perms(servers: Sequence[str], cred: Dict[str, str]) -> None:
    perm_script = _build_perm_script()
    results: List[Dict[str, Any]] = []
    for i, srv in enumerate(servers, 1):
        _server_header(srv, i, len(servers))
        _console("    Setting ownership and permissions...")
        try:
            r = _run_remote_ps(srv, cred["username"], cred["password"], perm_script)
            if r.get("Status") == "SUCCESS":
                _console(f"    SUCCESS  Owner : {r.get('Owner')}")
            else:
                _console(f"    FAILED   Error : {r.get('Error')}")
            results.append(r)
        except Exception as exc:
            _console(f"    WinRM ERROR: {exc}")
            results.append({"Server": srv, "Action": "TakeOwnership + FullControl",
                            "Status": "WinRM_ERROR", "Error": str(exc)})
        if _abort_evt.is_set():
            _console("  [Aborted by user]")
            break
    show_what_next("Perms", results)


def invoke_backup(servers: Sequence[str], cred: Dict[str, str], backup_dest: str) -> None:
    backup_script = _build_backup_script(backup_dest)
    results: List[Dict[str, Any]] = []
    _console(f"\n  Backing up GracePeriod key on {len(servers)} server(s)...")
    _console(f"  Key : {GRACE_DISPLAY_PATH}")
    _console(f"  Dest: {backup_dest}")
    for i, srv in enumerate(servers, 1):
        _server_header(srv, i, len(servers))
        _console("    Backing up GracePeriod registry key...")
        try:
            r = _run_remote_ps(srv, cred["username"], cred["password"], backup_script)
            status = r.get("Status")
            if status == "SUCCESS":
                _console(f"    BACKED UP -> {r.get('BackupFile')}")
            elif status == "NOT_FOUND":
                _console("    NOT FOUND (key absent - nothing to back up)")
            else:
                _console(f"    FAILED: {r.get('Error')}")
            results.append(r)
        except Exception as exc:
            _console(f"    WinRM ERROR: {exc}")
            results.append({"Server": srv, "Action": "Backup GracePeriod",
                            "Status": "WinRM_ERROR", "Error": str(exc)})
        if _abort_evt.is_set():
            _console("  [Aborted by user]")
            break
    show_what_next("Backup", results)


def invoke_delete(servers: Sequence[str], cred: Dict[str, str]) -> None:
    results: List[Dict[str, Any]] = []
    _console(f"\n  Deleting GracePeriod key on {len(servers)} server(s)...")
    _console(f"  Path: {GRACE_DISPLAY_PATH}")
    for i, srv in enumerate(servers, 1):
        _server_header(srv, i, len(servers))
        _console(f"    Deleting: {GRACE_DISPLAY_PATH}")
        try:
            r = _run_remote_ps(srv, cred["username"], cred["password"], DELETE_SCRIPT)
            status = r.get("Status")
            if status == "DELETED":
                _console("    DELETED")
            elif status == "NOT_FOUND":
                _console("    NOT FOUND (already gone)")
            else:
                _console(f"    FAILED: {r.get('Error')}")
            results.append(r)
        except Exception as exc:
            _console(f"    WinRM ERROR: {exc}")
            results.append({"Server": srv, "Action": "Delete GracePeriod",
                            "KeyPath": GRACE_DISPLAY_PATH, "Status": "WinRM_ERROR", "Error": str(exc)})
        if _abort_evt.is_set():
            _console("  [Aborted by user]")
            break
    show_what_next("Delete", results)


def invoke_restart(servers: Sequence[str], cred: Dict[str, str]) -> None:
    results: List[Dict[str, Any]] = []
    for i, srv in enumerate(servers, 1):
        _server_header(srv, i, len(servers))
        _console("    Restarting Remote Desktop Services (TermService) — waiting up to 30s...")
        try:
            r = _run_remote_ps(srv, cred["username"], cred["password"], RESTART_SCRIPT)
            _console(f"    {r.get('Status')}")
            results.append(r)
        except Exception as exc:
            _console(f"    WinRM ERROR: {exc}")
            results.append({"Server": srv, "Action": "Restart TermService",
                            "Status": "WinRM_ERROR", "Error": str(exc)})
        if _abort_evt.is_set():
            _console("  [Aborted by user]")
            break
    show_what_next("Restart", results)


def invoke_fix_rdp(servers: Sequence[str], cred: Dict[str, str], backup_dest: str) -> None:
    perm_script   = _build_perm_script()
    backup_script = _build_backup_script(backup_dest)
    all_results: List[Dict[str, Any]] = []

    for i, srv in enumerate(servers, 1):
        _server_header(srv, i, len(servers))

        # ── Step 1: Take ownership + Full Control ────────────────────────────
        _console("    [1/4] Taking ownership + granting Full Control on RCM key...")
        perm_ok = False
        try:
            rp = _run_remote_ps(srv, cred["username"], cred["password"], perm_script)
            if rp.get("Status") == "SUCCESS":
                _console(f"    OK  Owner: {rp.get('Owner')}")
                perm_ok = True
            else:
                _console(f"    FAILED: {rp.get('Error')}")
            all_results.append(rp)
        except Exception as exc:
            _console(f"    WinRM ERROR: {exc}")
            all_results.append({"Server": srv, "Action": "TakeOwnership + FullControl",
                                 "Status": "WinRM_ERROR", "Error": str(exc)})

        if not perm_ok:
            _console("    [2/4] Skipped — permissions step failed")
            _console("    [3/4] Skipped — permissions step failed")
            _console("    [4/4] Skipped — permissions step failed")
            all_results.append({"Server": srv, "Action": "Backup GracePeriod",
                                 "Status": "SKIPPED", "Error": "Perms failed"})
            all_results.append({"Server": srv, "Action": "Delete GracePeriod",
                                 "Status": "SKIPPED", "Error": "Perms failed"})
            all_results.append({"Server": srv, "Action": "Restart TermService",
                                 "Status": "SKIPPED", "Error": "Perms failed"})
            if _abort_evt.is_set():
                _console("  [Aborted by user]")
                break
            continue

        # ── Step 2: Backup GracePeriod ───────────────────────────────────────
        _console(f"    [2/4] Backing up GracePeriod key to: {backup_dest}")
        _console(f"           {GRACE_DISPLAY_PATH}")
        try:
            rb = _run_remote_ps(srv, cred["username"], cred["password"], backup_script)
            status = rb.get("Status")
            if status == "SUCCESS":
                _console(f"    BACKED UP -> {rb.get('BackupFile')}")
            elif status == "NOT_FOUND":
                _console("    NOT FOUND (key absent - backup skipped, continuing)")
            else:
                _console(f"    WARNING: Backup failed: {rb.get('Error')} — continuing anyway")
            all_results.append(rb)
        except Exception as exc:
            _console(f"    WinRM ERROR (backup): {exc} — continuing anyway")
            all_results.append({"Server": srv, "Action": "Backup GracePeriod",
                                 "Status": "WinRM_ERROR", "Error": str(exc)})

        # ── Step 3: Delete GracePeriod ───────────────────────────────────────
        _console(f"    [3/4] Deleting GracePeriod key...")
        _console(f"           {GRACE_DISPLAY_PATH}")
        try:
            rd = _run_remote_ps(srv, cred["username"], cred["password"], DELETE_SCRIPT)
            status = rd.get("Status")
            if status == "DELETED":
                _console("    DELETED")
            elif status == "NOT_FOUND":
                _console("    NOT FOUND (already gone)")
            else:
                _console(f"    FAILED: {rd.get('Error')}")
            all_results.append(rd)
        except Exception as exc:
            _console(f"    WinRM ERROR: {exc}")
            all_results.append({"Server": srv, "Action": "Delete GracePeriod",
                                 "Status": "WinRM_ERROR", "Error": str(exc)})

        # ── Step 4: Restart TermService ──────────────────────────────────────
        _console("    [4/4] Restarting Remote Desktop Services (up to 30s)...")
        try:
            rr = _run_remote_ps(srv, cred["username"], cred["password"], RESTART_SCRIPT)
            _console(f"    {rr.get('Status')}")
            all_results.append(rr)
        except Exception as exc:
            _console(f"    WinRM ERROR: {exc}")
            all_results.append({"Server": srv, "Action": "Restart TermService",
                                 "Status": "WinRM_ERROR", "Error": str(exc)})

        if _abort_evt.is_set():
            _console("  [Aborted by user]")
            break

    show_what_next("FixRDP", all_results)


# Module-level log path — updated by the app on startup
LOG_PATH: Path = Path.home() / "Downloads" / "RDP-Fix.log"


# ════════════════════════════════════════════════════════════════════════════
# 6.  Main GUI  —  RDPFixApp
# ════════════════════════════════════════════════════════════════════════════

class RDPFixApp:
    """
    Single-window GUI.  Layout:

        Row 0  [Servers panel]  [Credentials panel]
        Row 1  [Operations panel]
        Row 2  [Output log panel]          ← expands with window
        Row 3  [Status bar]
    """

    # ── 6a. Startup ─────────────────────────────────────────────────────────

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("RDP Fix Utility")
        self.root.minsize(900, 700)
        self.root.resizable(True, True)
        self.root.configure(bg=PG_LIGHT)

        self._q: "queue.Queue[tuple[str, str]]" = queue.Queue()
        self._worker:  Optional[threading.Thread] = None
        self._pass_entry: Optional[tk.Entry]      = None

        self._init_logging()
        self._patch_module_io()
        self._build_ui()
        self._poll_queue()          # start the 50 ms queue-drain loop

    def _init_logging(self) -> None:
        global LOG_PATH
        stamp    = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        log_dir  = Path.home() / "Downloads"
        log_dir.mkdir(parents=True, exist_ok=True)
        LOG_PATH = log_dir / f"RDP-Fix-{stamp}.log"
        logging.basicConfig(
            filename=str(LOG_PATH), level=logging.INFO,
            format="%(asctime)s %(levelname)s %(message)s",
        )

    def _patch_module_io(self) -> None:
        """Redirect module-level I/O to the GUI log panel."""
        global _console, show_info_popup, show_confirm_popup
        q = self._q

        def _gui_console(msg: str = "") -> None:
            q.put(("log", msg))
            logging.info(msg)

        def _gui_info(title: str, message: str) -> None:
            q.put(("log", ""))
            q.put(("log", f"=== {title} ==="))
            for line in message.splitlines():
                q.put(("log", line))
            q.put(("log", ""))

        _console           = _gui_console
        show_info_popup    = _gui_info
        show_confirm_popup = lambda *_: True   # confirmed via button click

    # ── 6b. UI construction ──────────────────────────────────────────────────

    def _build_ui(self) -> None:
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(2, weight=1)

        top = tk.Frame(self.root, bg=PG_LIGHT)
        top.grid(row=0, column=0, sticky="ew", padx=8, pady=(8, 0))
        top.columnconfigure(0, weight=1)
        self._servers_panel(top)
        self._creds_panel(top)
        self._ops_panel(self.root)
        self._log_panel(self.root)
        self._status_bar(self.root)

    def _servers_panel(self, parent: tk.Widget) -> None:
        frm = tk.LabelFrame(parent, text=" Target Servers ",
                            padx=6, pady=6, bg=PG_LIGHT,
                            fg=PERSIAN_GREEN, font=("Segoe UI", 9, "bold"))
        frm.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        frm.columnconfigure(1, weight=1)
        frm.rowconfigure(0, weight=1)

        # Left: Persian Green label block
        left = tk.Frame(frm, bg=PERSIAN_GREEN, width=140)
        left.grid(row=0, column=0, sticky="nsew")
        left.grid_propagate(False)
        tk.Label(left, text="Server names *", bg=PERSIAN_GREEN, fg="white",
                 font=("Segoe UI", 10, "bold"), anchor="nw",
                 justify="left", padx=8, pady=8).pack(anchor="nw")

        # Right: plain text area (one server per line — edit like notepad)
        right = tk.Frame(frm, bg="white", bd=1, relief="sunken")
        right.grid(row=0, column=1, sticky="nsew")
        right.columnconfigure(0, weight=1)
        right.rowconfigure(0, weight=1)

        vsb = tk.Scrollbar(right, orient="vertical")
        self._srv_text = tk.Text(right, height=6, wrap="none",
                                 yscrollcommand=vsb.set,
                                 font=("Segoe UI", 9), bg="white",
                                 relief="flat", padx=6, pady=6,
                                 fg="#aaaaaa")
        vsb.config(command=self._srv_text.yview)
        self._srv_text.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")

        self._srv_placeholder = "Enter server names...."
        self._srv_text.insert("1.0", self._srv_placeholder)
        self._srv_text.bind("<FocusIn>",  self._srv_placeholder_clear)
        self._srv_text.bind("<FocusOut>", self._srv_placeholder_restore)

    def _creds_panel(self, parent: tk.Widget) -> None:
        frm = tk.LabelFrame(parent, text=" Credentials ",
                            padx=8, pady=6, bg=PG_LIGHT,
                            fg=PERSIAN_GREEN, font=("Segoe UI", 9, "bold"))
        frm.grid(row=0, column=1, sticky="nsew")

        self._cred_user = tk.StringVar()
        self._cred_pass = tk.StringVar()

        fields = [
            ("Username", self._cred_user, False),
            ("Password", self._cred_pass, True),
        ]
        for i, (label, var, is_pass) in enumerate(fields):
            tk.Label(frm, text=label, anchor="w", width=10,
                     bg=PG_LIGHT, font=("Segoe UI", 9)).grid(
                row=i, column=0, sticky="w", pady=3)
            entry = tk.Entry(frm, textvariable=var,
                             show="*" if is_pass else "", width=26,
                             font=("Segoe UI", 9))
            entry.grid(row=i, column=1, pady=3)
            if is_pass:
                self._pass_entry = entry

        tk.Label(frm, text=f"Domain: {DEFAULT_DOMAIN}",
                 anchor="w", fg="#666666", bg=PG_LIGHT,
                 font=("Segoe UI", 8, "italic")).grid(
            row=len(fields), column=0, columnspan=2, sticky="w", pady=(6, 0))

    def _ops_panel(self, parent: tk.Widget) -> None:
        frm = tk.LabelFrame(parent, text=" Operations ",
                            padx=8, pady=6, bg=PG_LIGHT,
                            fg=PERSIAN_GREEN, font=("Segoe UI", 9, "bold"))
        frm.grid(row=1, column=0, sticky="ew", padx=8, pady=6)
        self._op_btns: List[tk.Button] = []

        # Row A: four individual operations
        row_a = tk.Frame(frm, bg=PG_LIGHT)
        row_a.pack(fill="x")
        for text, cmd, bg in [
            ("Review",                    self._on_review,     PERSIAN_GREEN),
            ("Permission to RCM folder",  self._on_perms,      PG_DARK),
            ("Backup GracePeriod",         self._on_backup,     PG_DARKER),
            ("Delete GracePeriod folder",  self._on_delete,     "#C0392B"),
        ]:
            self._op_btns.append(self._op_button(row_a, text, cmd, bg, width=22))

        # Row B: compound + restart + abort
        row_b = tk.Frame(frm, bg=PG_LIGHT)
        row_b.pack(fill="x")
        self._op_btns.append(
            self._op_button(row_b, "Restart RDS service",
                            self._on_restart, "#6c3483", width=22))
        self._op_btns.append(
            self._op_button(row_b, "Fix RDP  —  FIX RDP NOW",
                            self._on_fix_rdp, "#922b21", width=30,
                            font=("Segoe UI", 10, "bold")))
        self._abort_btn = tk.Button(
            row_b, text="Abort", width=10, state="disabled",
            command=self._request_abort,
            bg="#555555", fg="white", activebackground="#333333",
            font=("Segoe UI", 9, "bold"), relief="raised")
        self._abort_btn.pack(side="right", padx=3, pady=3)

    def _op_button(self, parent: tk.Widget, text: str, cmd: Callable,
                   bg: str, width: int = 15,
                   font: tuple = ("Segoe UI", 9, "bold")) -> tk.Button:
        btn = tk.Button(parent, text=text, width=width, command=cmd,
                        bg=bg, fg="white", activebackground=bg,
                        font=font, relief="raised")
        btn.pack(side="left", padx=3, pady=3)
        return btn

    def _log_panel(self, parent: tk.Widget) -> None:
        frm = tk.LabelFrame(parent, text=" Output Log ",
                            padx=6, pady=4, bg=PG_LIGHT,
                            fg=PERSIAN_GREEN, font=("Segoe UI", 9, "bold"))
        frm.grid(row=2, column=0, sticky="nsew", padx=8, pady=(0, 4))
        frm.columnconfigure(0, weight=1)
        frm.rowconfigure(0, weight=1)
        parent.rowconfigure(2, weight=1)

        self._log_text = scrolledtext.ScrolledText(
            frm, state="disabled", wrap="word",
            font=("Consolas", 9), bg="#1e1e1e", fg="#d4d4d4")
        self._log_text.grid(row=0, column=0, sticky="nsew")

        for tag, fg, bold in [
            ("ok",      "#4ec9b0", False),
            ("warn",    "#dcdcaa", False),
            ("error",   "#f44747", False),
            ("section", "#569cd6", True),
            ("ts",      "#858585", False),
        ]:
            font_val = ("Consolas", 9, "bold") if bold else ("Consolas", 9)
            self._log_text.tag_configure(tag, foreground=fg, font=font_val)

        btn_row = tk.Frame(frm, bg=PG_LIGHT)
        btn_row.grid(row=1, column=0, sticky="e", pady=(3, 0))
        tk.Button(btn_row, text="Clear", command=self._clear_log,
                  bg=PG_DARK, fg="white").pack(side="left", padx=2)
        tk.Button(btn_row, text="Save…", command=self._save_log,
                  bg=PG_DARK, fg="white").pack(side="left", padx=2)

    def _status_bar(self, parent: tk.Widget) -> None:
        bar = tk.Frame(parent, relief="sunken", bd=1, bg=PG_LIGHT)
        bar.grid(row=3, column=0, sticky="ew")
        bar.columnconfigure(0, weight=1)
        self._status_var = tk.StringVar(value="Ready")
        tk.Label(bar, textvariable=self._status_var,
                 anchor="w", padx=8, bg=PG_LIGHT,
                 fg=PG_DARKER, font=("Segoe UI", 9, "bold")).grid(row=0, column=0, sticky="w")
        tk.Label(bar, text=f"Log: {LOG_PATH}",
                 anchor="e", padx=8, bg=PG_LIGHT, fg="#888",
                 font=("Segoe UI", 8)).grid(row=0, column=1, sticky="e")

    # ── 6c. Server list helpers ──────────────────────────────────────────────

    def _srv_placeholder_clear(self, _event: tk.Event) -> None:
        if self._srv_text.get("1.0", "end").strip() == self._srv_placeholder:
            self._srv_text.delete("1.0", "end")
            self._srv_text.config(fg="#1e1e1e")

    def _srv_placeholder_restore(self, _event: tk.Event) -> None:
        if not self._srv_text.get("1.0", "end").strip():
            self._srv_text.insert("1.0", self._srv_placeholder)
            self._srv_text.config(fg="#aaaaaa")

    def _servers(self) -> List[str]:
        content = self._srv_text.get("1.0", "end").strip()
        if not content or content == self._srv_placeholder:
            return []
        return [line.strip() for line in content.splitlines() if line.strip()]

    # ── 6d. Credentials helpers ──────────────────────────────────────────────

    def _creds(self) -> Dict[str, str]:
        user = self._cred_user.get().strip()
        return {
            "username": f"{DEFAULT_DOMAIN}\\{user}" if user else user,
            "password": self._cred_pass.get(),
        }

    # ── 6e. Log output helpers ───────────────────────────────────────────────

    def _tag_for(self, msg: str) -> str:
        mu = msg.upper()
        if any(k in mu for k in ("ERROR", "FAILED", "FATAL", "WINRM ERROR")):
            return "error"
        if any(k in mu for k in ("*** GRACE", "!! CRITICAL", "WARNING")):
            return "warn"
        if any(k in mu for k in ("OK", "SUCCESS", "DELETED", "RUNNING",
                                  "CONFIGURED", "BACKED UP")):
            return "ok"
        if any(k in msg for k in ("===", "---", "+==")):
            return "section"
        return "ts"

    def _log(self, msg: str) -> None:
        self._log_text.config(state="normal")
        ts = _dt.datetime.now().strftime("%H:%M:%S")
        self._log_text.insert("end", f"[{ts}] ", "ts")
        self._log_text.insert("end", f"{msg}\n", self._tag_for(msg))
        self._log_text.see("end")
        self._log_text.config(state="disabled")

    def _clear_log(self) -> None:
        self._log_text.config(state="normal")
        self._log_text.delete("1.0", "end")
        self._log_text.config(state="disabled")

    def _save_log(self) -> None:
        path = filedialog.asksaveasfilename(
            title="Save log", defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
            initialfile=f"RDP-Fix-{_dt.datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")
        if path:
            Path(path).write_text(self._log_text.get("1.0", "end"), encoding="utf-8")

    def _poll_queue(self) -> None:
        try:
            while True:
                kind, payload = self._q.get_nowait()
                if kind == "log":
                    self._log(payload)
                elif kind == "status":
                    self._status_var.set(payload)
                elif kind == "done":
                    self._on_worker_done()
        except queue.Empty:
            pass
        self.root.after(50, self._poll_queue)

    # ── 6f. Worker thread helpers ────────────────────────────────────────────

    def _set_op_buttons(self, state: str) -> None:
        for b in self._op_btns:
            b.config(state=state)
        self._abort_btn.config(state="normal" if state == "disabled" else "disabled")

    def _request_abort(self) -> None:
        _abort_evt.set()
        self._q.put(("status", "Aborting — finishing current server…"))
        self._q.put(("log",    "  [Abort requested — will stop after current server completes]"))

    def _on_worker_done(self) -> None:
        self._set_op_buttons("normal")
        _abort_evt.clear()
        self._status_var.set("Ready")

    def _run_in_thread(self, label: str, fn: Callable, *args: Any) -> None:
        if self._worker and self._worker.is_alive():
            messagebox.showwarning("Busy", "An operation is already running.", parent=self.root)
            return
        self._set_op_buttons("disabled")
        self._status_var.set(f"Running: {label}…")
        _abort_evt.clear()

        def _target() -> None:
            try:
                _ensure_winrm()
                fn(*args)
            except SystemExit:
                pass
            except Exception as exc:
                self._q.put(("log", f"FATAL ERROR: {exc}"))
            finally:
                self._q.put(("done", ""))

        self._worker = threading.Thread(target=_target, daemon=True)
        self._worker.start()

    # ── 6g. Validation + confirm (shared by all operation handlers) ──────────

    def _validate(self) -> Optional[tuple]:
        servers = self._servers()
        if not servers:
            messagebox.showwarning("No servers",
                                   "Add at least one target server.", parent=self.root)
            return None
        cred = self._creds()
        if not cred["username"]:
            messagebox.showwarning("No credentials",
                                   "Enter a username.", parent=self.root)
            return None
        return servers, cred

    def _confirm(self, title: str, servers: List[str], body: str) -> bool:
        return messagebox.askyesno(
            title,
            f"{body}\n\nTarget servers ({len(servers)}):\n"
            + "\n".join(f"  • {s}" for s in servers) + "\n\nProceed?",
            parent=self.root, default=messagebox.NO)

    def _ask_backup_dest(self) -> Optional[str]:
        dest = simpledialog.askstring(
            "Backup Destination",
            "Enter the backup path on each remote server.\n\n"
            "NOTE: This path is created on the REMOTE server (not this machine).\n"
            "Use a UNC path (e.g. \\\\jumpserver\\backups) if you want backups\n"
            "accessible from here.\n\n"
            "Examples:\n"
            "  C:\\Backups\n"
            "  \\\\jumpserver\\RDPBackups",
            parent=self.root)
        if dest:
            dest = dest.strip()
        return dest if dest else None

    # ── 6h. Operation handlers ───────────────────────────────────────────────

    def _on_review(self) -> None:
        pair = self._validate()
        if not pair:
            return
        servers, cred = pair
        self._run_in_thread("Review", invoke_audit, servers, cred)

    def _on_perms(self) -> None:
        pair = self._validate()
        if not pair:
            return
        servers, cred = pair
        body = _CONFIRM_PERMS.format(user=cred["username"])
        if not self._confirm("Permission to RCM folder", servers, body):
            return
        self._run_in_thread("Permission to RCM folder", invoke_perms, servers, cred)

    def _on_backup(self) -> None:
        pair = self._validate()
        if not pair:
            return
        servers, cred = pair
        backup_dest = self._ask_backup_dest()
        if not backup_dest:
            return
        body = f"{_CONFIRM_BACKUP}\n\nBackup destination: {backup_dest}"
        if not self._confirm("Backup GracePeriod", servers, body):
            return
        self._run_in_thread("Backup GracePeriod", invoke_backup, servers, cred, backup_dest)

    def _on_delete(self) -> None:
        pair = self._validate()
        if not pair:
            return
        servers, cred = pair
        if not self._confirm("Delete GracePeriod folder", servers, _CONFIRM_DELETE):
            return
        self._run_in_thread("Delete GracePeriod folder", invoke_delete, servers, cred)

    def _on_restart(self) -> None:
        pair = self._validate()
        if not pair:
            return
        servers, cred = pair
        if not self._confirm("Restart RDS service", servers, _CONFIRM_RESTART):
            return
        self._run_in_thread("Restart RDS service", invoke_restart, servers, cred)

    def _on_fix_rdp(self) -> None:
        pair = self._validate()
        if not pair:
            return
        servers, cred = pair
        backup_dest = self._ask_backup_dest()
        if not backup_dest:
            return
        body = (f"Backup destination: {backup_dest}\n\n"
                + _CONFIRM_FIX_RDP.format(user=cred["username"]))
        if not self._confirm("Fix RDP", servers, body):
            return
        self._run_in_thread("Fix RDP", invoke_fix_rdp, servers, cred, backup_dest)


# ════════════════════════════════════════════════════════════════════════════
# 7.  Entry point
# ════════════════════════════════════════════════════════════════════════════

def main() -> None:
    root = tk.Tk()
    RDPFixApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
