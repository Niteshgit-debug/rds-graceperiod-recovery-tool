# RDS Grace-Period Recovery Tool

**Remotely restore broken RDP on Windows RDS servers — over WinRM, no console or vCenter access required.**

When Remote Desktop Services (RDS) runs without a configured/reachable license server, Windows starts a **licensing grace period**. When that grace period expires, **RDP stops working** — which is exactly when you can no longer log in to fix it.

This tool solves that chicken-and-egg problem. It connects to affected servers over **WinRM (port 5985)**, which keeps working even when RDP is down, and remediates the issue end-to-end across one or many servers.

> Reduces recovery time from **30–40 minutes of manual work to under 5 minutes per server (~85% faster)**.

---

## Two front-ends, one engine

| File | Description |
|------|-------------|
| `RDS-RCM-Fix.ps1` | Menu-driven PowerShell script — run from any Windows jumphost |
| `RDS_Fix_Tool.pyw` | Python + Tkinter GUI — double-click, no console window |

Both perform the same remote operations.

---

## What it does

1. **Audit** — reports RDS grace-period days remaining, licensing mode, configured license servers, TermService status, and the RCM registry key owner for each server.
2. **Take ownership + Full Control** — the `RCM` registry key is protected so that even local administrators cannot modify it by default. The tool enables `SeTakeOwnershipPrivilege` + `SeRestorePrivilege` (via a small C#/P-Invoke helper compiled on the remote host), takes ownership, and grants Full Control.
3. **Backup** — exports the `GracePeriod` key to a `.reg` file before any destructive change.
4. **Delete GracePeriod** — removes the `GracePeriod` subkey, which resets the grace period.
5. **Restart Remote Desktop Services** — restarts `TermService` and polls up to 30s for a `Running` state.
6. **Configure RDS licensing** *(long-term fix)* — sets the license server + licensing mode (Per User / Per Device) via CIM so the problem does not recur.

A **"Fix RDP"** action chains steps 2→3→4→5 in one click, with per-server, per-step status.

---

## Why it's safe

- **Audit-first** workflow and explicit **confirmation prompts** before any change.
- **Backup before delete** — always exports the key first.
- **Structured results** (JSON) and **full transcript logging** for every run.
- **Per-server isolation** — a failure on one server doesn't stop the batch; dependent steps are skipped if a prerequisite step fails.
- **Abort** support (GUI) to stop cleanly after the current server.
- Context-aware **"What to do next"** guidance after every action.

---

## How it works

```
Jumphost ──WinRM (5985)──► RDS Server 1
                          ► RDS Server 2
                          ► RDS Server N
```

All logic runs remotely via `Invoke-Command` (PowerShell) / `pywinrm` (Python). Because WinRM is independent of RDP, the servers are reachable and fixable even when RDP itself is broken.

**Registry keys involved:**

```
RCM key     : HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server\RCM
GracePeriod : HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server\RCM\GracePeriod
```

---

## Requirements

- A Windows **jumphost** with WinRM connectivity to the target servers
- An account in the **local Administrators** group on each target server
- WinRM enabled on targets (`Enable-PSRemoting -Force`)

**PowerShell version:** Windows PowerShell 5.1+ (no extra modules)

**Python version:**
- Python 3.8+
- `pip install pywinrm`
- `tkinter` (included with standard CPython on Windows)

---

## Usage

### PowerShell

```powershell
# Prompt for servers via a GUI input box
.\RDS-RCM-Fix.ps1

# One server
.\RDS-RCM-Fix.ps1 -ComputerName RDSH01

# Multiple servers
.\RDS-RCM-Fix.ps1 -ComputerName RDSH01,RDSH02,RDSH03

# From a file (one server per line; # for comments)
.\RDS-RCM-Fix.ps1 -ComputerListFile C:\Servers\rds-servers.txt
```

You'll be prompted for admin credentials, then presented with the menu:

```
1 — Audit        Check RDS grace period + license status
2 — Perms        Take ownership + Full Control on RCM key
3 — Delete       Delete GracePeriod key (requires Perms)
4 — Restart      Restart Remote Desktop Services
5 — Full Fix     Perms + Delete + Restart  [FIX RDP NOW]
6 — RDS License  Set license server + mode [LONG-TERM FIX]
7 — Exit
```

**Recommended flow:** run **Audit** first to confirm the problem → run **Full Fix** to restore RDP → optionally run **RDS License** to prevent recurrence.

### Python GUI

```
python RDS_Fix_Tool.pyw
```

Enter the target server names (one per line), your admin username/password, then use the operation buttons. Output streams to the built-in log panel and can be saved to a file.

> Set `DEFAULT_DOMAIN` near the top of the script to match your Active Directory domain.

---

## Tech

PowerShell · Python · Tkinter · WinRM (pywinrm) · C# / P-Invoke · CIM / WMI · Windows Server · Remote Desktop Services (RDS)

---

## Disclaimer

Provided as-is for educational and operational reference. Deleting the `GracePeriod` key resets the RDS grace period; the correct long-term fix is a properly licensed RDS deployment (activated RD Licensing server with valid CALs). Test in a non-production environment first, and ensure you are authorised to run administrative changes against the target servers.
