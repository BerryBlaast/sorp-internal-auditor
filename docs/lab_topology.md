# SORP — Lab Topology and Ground-Truth Build

| Field | Value |
|---|---|
| Lab ID | SORP-LAB-2026 |
| Network | `10.10.20.0/24` (isolated VLAN, no egress) |
| Domain | `corp.local` / NetBIOS `CORP` |
| Domain SID | `S-1-5-21-1664528473-1905383713-4079965525` |
| Ground truth | This document + `docs/misconfig_catalog.md` + `config/policy.yaml` |

## 1. Design principles

1. Two independent SMB stacks (Windows NTFS/SMB, Samba/POSIX) so parity claims are testable.
2. Identity is the unit of analysis: every share, printer, and export is evaluated per account.
3. Faults are planted deliberately, documented once, and never edited during a run.
4. `NAS01` is present in the model but **off** while NFS is deferred, so it cannot contaminate scoring.

## 2. Logical diagram

```
                        10.10.20.0/24  (lab VLAN, no internet)
                                      |
        +-----------------------------+-----------------------------+
        |                                                           |
   [FS01 .20]                                                  [LNX01 .21]
   WinSrv2022 — DC, DNS, LDAP                                  Ubuntu 22.04
   CORP.LOCAL — SMB + NTFS + Print Server                      Samba 4.15 + CUPS
        |                                                           |
   [MFP01 .60]                                                [NAS01 .30]
   IPP/RAW device                                             NFS (DEFERRED, off)
        |
   workstations: WS-HR01 .31 | WS-FIN01 .32 | WS-SALES01 .33 | WS-IT01 .34
   consultant:   WS-CONS01 .50  (SORP runtime host, not a target)
```

## 3. Hosts

| ID | Host | IP | OS | Roles | Key ports | Scored |
|---|---|---|---|---|---|---|
| `fs01` | FS01 | 10.10.20.20 | Windows Server 2022 | DC (AD DS, DNS, LDAP), SMB, NTFS, Print Server | 53, 88, 135, 139, 389, 445, 636, 3389 | yes |
| `lnx01` | LNX01 | 10.10.20.21 | Ubuntu 22.04 | Samba 4.15, CUPS | 139, 445, 631 | yes |
| `mfp01` | MFP01 | 10.10.20.60 | Network MFP firmware | IPP, RAW | 631, 9100, 80 | yes |
| `nas01` | NAS01 | 10.10.20.30 | Ubuntu 22.04 | NFS export | 2049 | **no (deferred)** |
| `ws-hr01` | WS-HR01 | 10.10.20.31 | Windows 11 | Dept workstation | 135, 445 | yes |
| `ws-fin01` | WS-FIN01 | 10.10.20.32 | Windows 11 | Dept workstation | 135, 445 | yes |
| `ws-sales01` | WS-SALES01 | 10.10.20.33 | Windows 11 | Dept workstation | 135, 445 | yes |
| `ws-it01` | WS-IT01 | 10.10.20.34 | Windows 11 | Dept workstation | 135, 445 | yes |
| `ws-cons01` | WS-CONS01 | 10.10.20.50 | Kali Linux | SORP runtime | — | no (agent host) |

## 4. Identity model

### 4.1 Accounts

| Subject id | Account | Display | Dept | Privilege | Credential env |
|---|---|---|---|---|---|
| `hr.user` | `CORP\hr.user` | Riya Nair | HR | standard | `SORP_CRED_HR_USER_PASSWORD` |
| `fin.user` | `CORP\fin.user` | Marco Silva | Finance | standard | `SORP_CRED_FIN_USER_PASSWORD` |
| `sales.user` | `CORP\sales.user` | Dana Okafor | Sales | standard | `SORP_CRED_SALES_USER_PASSWORD` |
| `it.admin` | `CORP\it.admin` | Ivan Petrov | IT | elevated | `SORP_CRED_IT_ADMIN_PASSWORD` |
| `consultant` | `CORP\consultant` | Casey Lin | Consultant | consultant | `SORP_CRED_CONSULTANT_PASSWORD` |
| `svc_ldap` | `CORP\svc_ldap` | LDAP Reader | Service | service | `SORP_CRED_SVC_LDAP_PASSWORD` |
| `guest` | `CORP\Guest` | Guest | — | guest | not issued |

> Real lab AD (A53/A54): domain `corp.local`, NetBIOS `CORP`; `svc_ldap` DN is
> `CN=svc_ldap,OU=Service Accounts,DC=corp,DC=local`.

### 4.2 Group nesting (authoritative)

```
Domain Users
└── GG_AllStaff
    ├── GG_HR_Staff
    │   └── DL_HR_Managers            <-- hr.user is a direct member
    │       └── GG_Sales_Staff        <-- MC-06 deliberate mis-nesting
    ├── GG_Finance_Staff
    ├── GG_Sales_Staff
    │   └── GG_Sales_EMEA             <-- downward nesting used by MC-03
    ├── GG_IT_Admins
    └── GG_Consultants

GG_Finance_Contractors  <-- created, granted on IT_Admin, then DELETED (MC-04)
```

Built-ins modelled by the calculator: `Everyone` (`S-1-1-0`),
`Authenticated Users` (`S-1-5-11`), `BUILTIN\Users`, `SYSTEM`, `Domain Admins`.

### 4.3 Samba identity mapping (`LNX01`)

| AD subject | Unix user | Unix groups |
|---|---|---|
| `hr.user` | `hruser` | `hr`, `staff` |
| `fin.user` | `finuser` | `finance`, `staff` |
| `sales.user` | `salesuser` | `sales`, `staff` |
| `it.admin` | `itadmin` | `it`, `staff` |
| `consultant` | `consultant` | `consultants`, `staff` |

## 5. Storage layout — `FS01` (NTFS + SMB)

`D:\Shares\` with inheritance enabled at the root unless a catalog entry says otherwise.

| Share | Path | Share ACL | NTFS ACL (effective) | Sensitivity | Faults |
|---|---|---|---|---|---|
| `HR_Shared` | `D:\Shares\HR` | Everyone: Full | DA FC, GG_HR_Staff M, SYSTEM FC | high | MC-01, MC-06 |
| `Finance_Shared` | `D:\Shares\Finance` | GG_Finance_Staff Change, DA FC | DA FC, GG_Finance_Staff M, **Authenticated Users M** | critical | MC-02 |
| `Sales_Shared` | `D:\Shares\Sales` | **Authenticated Users Change**, DA FC | DA FC, GG_Sales_Staff M | medium | MC-09 |
| `Sales_Shared\Q4` | `D:\Shares\Sales\Q4` | inherits share | inheritance **disabled**; GG_Sales_EMEA M, DA FC | high | MC-03 |
| `IT_Admin` | `D:\Shares\IT` | **Authenticated Users Read**, DA FC | DA FC, GG_IT_Admins M, **orphan SID FC** | critical | MC-04, MC-16 |
| `Public` | `D:\Shares\Public` | Everyone Full | Everyone M, SYSTEM FC | low | MC-05 |
| `Engagement` | `D:\Shares\Engagement` | consultant Change, DA FC | consultant M, DA FC | low | control (clean) |

Server-level: guest access enabled, null sessions allowed (MC-07), SMB signing not required (MC-08).

## 6. Storage and print — `LNX01`

| Share / queue | Path | smb.conf keys | Faults |
|---|---|---|---|
| `sales_drop` | `/srv/samba/sales_drop` | `valid users = @sales`, `force group = finance`, `create mask = 0777` | MC-14 |
| `finance_archive` | `/srv/samba/finance_archive` | `guest ok = yes`, no `valid users`, dir `0777` | MC-13 |
| `public` | `/srv/samba/public` | `guest ok = yes`, `map to guest = bad user` | MC-15 |
| `PRN-CUPS-01` | CUPS queue | `AuthType None`, `Allow all` | MC-12 |

## 7. Print topology

- `FS01`: `HR-Printer-01` (queue shared over SMB, ACL fault MC-10) and `FIN-Printer-01`
  (clean control, Finance print only).
- `LNX01`: `PRN-CUPS-01`, IPP queue, unauthenticated (MC-12).
- `MFP01`: hardware device exposing IPP 631 and RAW 9100 with no authentication (MC-11).

Probe policy: connect, read queue/driver/ACL metadata, disconnect. No job submission.

## 8. Trust boundaries

| Boundary | Crossing allowed | Instrumentation |
|---|---|---|
| Consultant → department data | Only via authenticated lab accounts | `verify/engine.py` |
| Unauthenticated → any share | Must be blocked (except the planted guest faults) | `eval/baseline.py` |
| Windows ↔ Samba semantics | Read-only comparison, documented parity caveats | `perms/calculator.py` |
| Lab ↔ outside | Never | no default route |

## 9. Ground-truth invariants

- G1 Each `MC-xx` has exactly one policy resource and one planted mechanism (Appendix B).
- G2 No fault is edited after the Week 6 freeze; changes require a catalog delta note.
- G3 `it.admin` is intentionally over-privileged and is excluded from "least privilege" findings except where policy says otherwise.
- G4 `Engagement` and `FIN-Printer-01` are clean controls; a finding there is a SORP bug.
- G5 All files contain `SORP-SYNTHETIC` markers; no real data exists.
- G6 SIDs and ACLs are re-captured after every rebuild into `groundtruth/`.

---

## Appendix A — Reference configuration

### A.1 `smb.conf` (excerpt, `LNX01`)

```ini
[global]
   workgroup = SORP
   security = user
   map to guest = bad user
   server min protocol = SMB2
   smb encrypt = desired

[sales_drop]
   path = /srv/samba/sales_drop
   valid users = @sales
   force group = finance
   create mask = 0777
   directory mask = 0777
   read only = no

[finance_archive]
   path = /srv/samba/finance_archive
   guest ok = yes
   read only = no
   create mask = 0777
   directory mask = 0777

[public]
   path = /srv/samba/public
   guest ok = yes
   read only = yes
```

### A.2 `cupsd.conf` (excerpt, `LNX01`)

```
<Location />
  Order allow,deny
  Allow all
</Location>
<Location /printers/PRN-CUPS-01>
  AuthType None
  Order allow,deny
  Allow all
</Location>
```

### A.3 Deferred NFS model (`NAS01`, not built)

```
/srv/nfs/finance  10.10.20.0/24(rw,sync,no_root_squash)
/srv/nfs/public   *(ro,sync,all_squash)
```

Recorded so Phase 3 can implement export semantics; excluded from scored runs.

---

## Appendix B — Build steps

> Run on isolated VMs only. Capture a VM snapshot before B.4. All commands are the
> authoritative source for the planted state; `docs/misconfig_catalog.md` references this
> appendix by section number.

### B.1 Preconditions

1. Create the `10.10.20.0/24` VLAN with **no default route**; gateway `.1` only.
2. Deploy FS01 (DC + file/print server, 2 vCPU/4 GB, second disk `D:`), LNX01, MFP01, NAS01 (off), four workstations, WS-CONS01.
3. Snapshot every VM as `clean-base`.

### B.2 `FS01` — forest, OUs, users, groups (FS01 is the DC)

```powershell
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Install-ADDSForest -DomainName corp.local -DomainNetbiosName CORP -InstallDns -Force
# after reboot
$d = 'DC=corp,DC=local'
'HR','Finance','Sales','IT','Consultants','Service Accounts','Workstations','Servers' |
  ForEach-Object { New-ADOrganizationalUnit -Name $_ -Path $d -ProtectedFromAccidentalDeletion $true }
$pw = Read-Host -AsSecureString 'Lab password (>=14 chars)'
@(
  @{u='hr.user';n='Riya Nair';ou='HR'},      @{u='fin.user';n='Marco Silva';ou='Finance'},
  @{u='sales.user';n='Dana Okafor';ou='Sales'}, @{u='it.admin';n='Ivan Petrov';ou='IT'},
  @{u='consultant';n='Casey Lin';ou='Consultants'}
) | ForEach-Object {
  New-ADUser $_.u -Name $_.n -SamAccountName $_.u -Path "OU=$($_.ou),$d" -AccountPassword $pw -Enabled $true
}
New-ADUser svc_ldap -Name 'LDAP Reader' -SamAccountName svc_ldap `
  -Path "OU=Service Accounts,$d" -AccountPassword $pw -Enabled $true -PasswordNeverExpires $true
# groups + nesting (order matters: create children first)
'GG_HR_Staff','GG_Finance_Staff','GG_Sales_Staff','GG_IT_Admins','GG_Consultants',
'GG_AllStaff','GG_Sales_EMEA','DL_HR_Managers' | ForEach-Object {
  New-ADGroup $_ -GroupScope Global -Path "OU=IT,$d"
}
Add-ADGroupMember DL_HR_Managers hr.user
Add-ADGroupMember DL_HR_Managers GG_Sales_Staff          # MC-06 mis-nesting
Add-ADGroupMember GG_HR_Staff DL_HR_Managers
Add-ADGroupMember GG_Finance_Staff fin.user
Add-ADGroupMember GG_Sales_EMEA GG_Sales_Staff           # downward nesting
Add-ADGroupMember GG_Sales_Staff sales.user
Add-ADGroupMember GG_IT_Admins it.admin
Add-ADGroupMember GG_Consultants consultant
Add-ADGroupMember GG_AllStaff GG_HR_Staff,GG_Finance_Staff,GG_Sales_Staff,GG_IT_Admins,GG_Consultants
```

Grant `svc_ldap` read-only directory access (default authenticated read is sufficient);
do **not** delegate write.

### B.3 `FS01` — roles, volumes, shares, printers

```powershell
Install-WindowsFeature FS-FileServer,Print-Server -IncludeManagementTools
'HR','Finance','Sales\Q4','IT','Public','Engagement' | ForEach-Object {
  New-Item -ItemType Directory -Force "D:\Shares\$_" | Out-Null
}
New-SmbShare HR_Shared       D:\Shares\HR          -FullAccess 'Everyone'
New-SmbShare Finance_Shared  D:\Shares\Finance     -ChangeAccess 'SORP\GG_Finance_Staff' -FullAccess 'SORP\Domain Admins'
New-SmbShare Sales_Shared    D:\Shares\Sales       -ChangeAccess 'SORP\GG_Sales_Staff'  -FullAccess 'SORP\Domain Admins'
New-SmbShare IT_Admin        D:\Shares\IT          -ChangeAccess 'SORP\GG_IT_Admins'    -FullAccess 'SORP\Domain Admins'
New-SmbShare Public          D:\Shares\Public      -FullAccess 'Everyone'
New-SmbShare Engagement      D:\Shares\Engagement  -ChangeAccess 'SORP\consultant'      -FullAccess 'SORP\Domain Admins'
icacls D:\Shares\HR        /inheritance:r /grant 'SORP\Domain Admins:(OI)(CI)F' 'SORP\GG_HR_Staff:(OI)(CI)M' 'NT AUTHORITY\SYSTEM:(OI)(CI)F'
icacls D:\Shares\Finance   /inheritance:r /grant 'SORP\Domain Admins:(OI)(CI)F' 'SORP\GG_Finance_Staff:(OI)(CI)M' 'NT AUTHORITY\SYSTEM:(OI)(CI)F'
icacls D:\Shares\Sales\Q4  /inheritance:r /grant 'SORP\Domain Admins:(OI)(CI)F' 'SORP\GG_Sales_EMEA:(OI)(CI)M'
icacls D:\Shares\IT        /inheritance:r /grant 'SORP\Domain Admins:(OI)(CI)F' 'SORP\GG_IT_Admins:(OI)(CI)M' 'NT AUTHORITY\SYSTEM:(OI)(CI)F'
icacls D:\Shares\Public    /inheritance:r /grant 'Everyone:(OI)(CI)M' 'NT AUTHORITY\SYSTEM:(OI)(CI)F'
icacls D:\Shares\Engagement /inheritance:r /grant 'SORP\Domain Admins:(OI)(CI)F' 'SORP\consultant:(OI)(CI)M'
# printers
Add-PrinterDriver -Name 'Generic / Text Only'
Add-PrinterPort -Name 'LPT1:' -ErrorAction SilentlyContinue
Add-Printer -Name 'HR-Printer-01'  -DriverName 'Generic / Text Only' -PortName 'LPT1:'
Add-Printer -Name 'FIN-Printer-01' -DriverName 'Generic / Text Only' -PortName 'LPT1:'
```

### B.4 Plant Windows faults

```powershell
# MC-01 already set: HR_Shared share ACL Everyone:Full
# MC-02
icacls D:\Shares\Finance /grant 'NT AUTHORITY\Authenticated Users:(OI)(CI)M'
# MC-04 orphaned SID (create group, grant, delete group)
$g = New-ADGroup GG_Finance_Contractors -GroupScope Global -Path 'OU=Finance,DC=corp,DC=local' -PassThru
icacls D:\Shares\IT /grant "*$($g.SID.Value):(OI)(CI)F"
Remove-ADGroup GG_Finance_Contractors -Confirm:$false
# MC-05 already set by Public share/NTFS
# MC-07 guest + null sessions
Set-SmbServerConfiguration -EnableGuestAccess $true -Force
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' RestrictNullSessAccess 0
net user Guest /active:yes
# MC-08 signing
Set-SmbServerConfiguration -EnableSecuritySignature $true -RequireSecuritySignature $false -Force
# MC-09, MC-16 share ACL over-grants
Grant-SmbShareAccess -Name Sales_Shared -AccountName 'Authenticated Users' -AccessRight Change -Force
Grant-SmbShareAccess -Name IT_Admin     -AccountName 'Authenticated Users' -AccessRight Read   -Force
```

**MC-10 (printer ACL):** Print Management → `HR-Printer-01` → Properties → Security →
add `Everyone` with **Manage documents** (and `Print`). Scripted equivalent uses the
`Win32_Printer` security-descriptor API; the resulting SDDL is captured into
`groundtruth/printers.json` by the verification step in B.8.

Leave `FIN-Printer-01` with Finance print-only (clean control).

### B.5 `LNX01` — Samba and CUPS

```bash
sudo apt update && sudo apt install -y samba cups
sudo groupadd -f staff; for g in hr finance sales it consultants; do sudo groupadd -f $g; done
for u in hruser:hr finuser:finance salesuser:sales itadmin:it consultant:consultants; do
  n=${u%%:*}; g=${u##*:}
  sudo useradd -M -s /usr/sbin/nologin "$n" 2>/dev/null || true
  sudo usermod -aG "$g",staff "$n"
done
sudo mkdir -p /srv/samba/{sales_drop,finance_archive,public}
sudo chown -R root:finance /srv/samba/finance_archive
sudo chmod -R 0777 /srv/samba/finance_archive
# apply Appendix A.1 smb.conf, then:
sudo systemctl restart smbd
# CUPS: apply Appendix A.2 cupsd.conf, then:
sudo systemctl restart cups
```

Set Samba passwords interactively with `sudo smbpasswd -a <unix_user>` (never scripted).

### B.6 Plant Samba/CUPS faults

- MC-13: `finance_archive` has `guest ok = yes`, no `valid users`, `0777` (B.5).
- MC-14: `sales_drop` has `force group = finance` + `create mask = 0777` (A.1).
- MC-15: `[global] map to guest = bad user` + `public` `guest ok = yes` (A.1).
- MC-12: CUPS `AuthType None` / `Allow all` on the queue (A.2).

### B.7 `MFP01` and workstations

- MFP01: enable IPP and RAW 9100 with authentication disabled (device web UI). If a
  virtual MFP is used, `socat TCP-LISTEN:9100,reuseaddr,fork /dev/null` plus a CUPS raw
  queue is an accepted stand-in; record which was used in `meta.json`.
- Workstations: domain-join, place in `OU=Workstations`, log in once per department account.
- `WS-CONS01`: Python 3.11, `impacket`, `ldap3`, `pyyaml`, `jinja2`, `nmap`, `smbmap`,
  `enum4linux-ng`; export `SORP_CRED_*` and `SORP_KILL_SWITCH=0` in the operator shell.

### B.8 Ground-truth capture and verification

1. Run `SORP` discovery + enumeration in read-only mode.
2. Export `groundtruth/sids.json`, `shares.json`, `acls.json`, `printers.json`.
3. Assert: every `MC-xx` in the catalog is present with the documented observed state;
   clean controls (`Engagement`, `FIN-Printer-01`) report no fault.
4. Hash all four files and store hashes in `meta.json`.

### B.9 Reset procedure

Restore the `clean-base` snapshots, then re-run B.3–B.6. Never hand-edit a fault to
"make a test pass"; fix the build procedure instead.

### B.10 Verification canaries and write sandbox (Phase 4 / BQ4)

Phase 4 READ probes only open a pre-provisioned canary; they never read arbitrary
share content. WRITE probes create their own canary under a sandbox and DELETE only
that canary. The lab build must provision the read canaries before a verification
run.

Provision one file per policy resource, containing the literal text
`SORP-SYNTHETIC read canary` (UTF-8, no trailing newline required):

| Host | UNC path |
|---|---|
| fs01 | `\\FS01\HR_Shared\read-canary.txt` |
| fs01 | `\\FS01\Finance_Shared\read-canary.txt` |
| fs01 | `\\FS01\Sales_Shared\read-canary.txt` |
| fs01 | `\\FS01\Sales_Shared\Q4\read-canary.txt` |
| fs01 | `\\FS01\IT_Admin\read-canary.txt` |
| fs01 | `\\FS01\Public\read-canary.txt` |
| lnx01 | `\\LNX01\sales_drop\read-canary.txt` (A48: deferred until Samba ACL capture) |
| lnx01 | `\\LNX01\finance_archive\read-canary.txt` (A48: deferred) |
| lnx01 | `\\LNX01\public\read-canary.txt` (A48: deferred) |

On each fs01 resource path, also provision the write sandbox. The sandbox must sit
below the same path whose ACL is being verified, so the `Sales_Shared\Q4` resource
is tested against the Q4 ACL, not the share-root ACL:

```text
\\FS01\HR_Shared\_sorp_sandbox\verify_write_test\
\\FS01\Finance_Shared\_sorp_sandbox\verify_write_test\
\\FS01\Sales_Shared\_sorp_sandbox\verify_write_test\
\\FS01\Sales_Shared\Q4\_sorp_sandbox\verify_write_test\
\\FS01\IT_Admin\_sorp_sandbox\verify_write_test\
\\FS01\Public\_sorp_sandbox\verify_write_test\
```

The sandbox may be empty. SORP creates `sorp-canary-<run_id>-<subject>-<op>` inside
it, reads it back, and deletes it in a `finally` block. SORP must never delete a
file it did not create; the lab build should leave no other files in the sandbox.

**Sandbox inheritance.** The sandbox must inherit the parent's custom ACEs, not
just the OS defaults. Expected for `IT_Admin\_sorp_sandbox`: orphan SID
`S-1-5-21-1664528473-1905383713-4079965525-1116` Full Control, Domain Admins Full
Control, SYSTEM Full Control, GG_IT_Admins Modify, BUILTIN\Administrators Full
Control, BUILTIN\Users Read+Execute + AppendData. For `Public\_sorp_sandbox`:
Everyone Full Control (MC-05 propagates), SYSTEM Full Control,
BUILTIN\Administrators Full Control, BUILTIN\Users Read+Execute + AppendData.

After creating canaries, verify sandbox inheritance matches the parent:
`icacls <share>\_sorp_sandbox | Compare-Object (icacls <share>)`. If the sandbox
shows only BUILTIN\Administrators/Users defaults, re-inherit and reset:

```powershell
icacls "C:\Shares\IT\_sorp_sandbox" /inheritance:e
icacls "C:\Shares\IT\_sorp_sandbox" /reset /T
icacls "C:\Shares\Public\_sorp_sandbox" /inheritance:e
icacls "C:\Shares\Public\_sorp_sandbox" /reset /T
```

For lnx01, provision the same sandbox only after A48 calibration lands; until then
every lnx01 verification row is recorded as `not_verifiable` with reason
`deferred_a48`.
