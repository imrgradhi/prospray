# prospray

Password-spraying wrapper around [NetExec](https://github.com/Pennyw0rth/NetExec) (`nxc`).
For **authorized security testing / pentest engagements only**.

## Why it exists
One command sprays a target across every major NetExec protocol (SMB, WinRM,
MSSQL, RDP, SSH, FTP, LDAP, VNC), automatically re-tries SMB/WinRM/MSSQL with
`--local-auth` (for when there's no domain), and by default prints **only**
confirmed valid credentials — protocol, domain-vs-local, and the hit itself.

## Auto-optimization (no flags needed)
Not every protocol's NetExec module can use every credential type. The tool
checks this itself and silently skips what can't work, whether or not `-m`
was given — no need to know NetExec's internals or pass extra flags:

| Credential (`-p`/`-P`) | Works on | `-H` (NTLM hash) | Works on | `-k` (Kerberos ticket) | Works on |
|---|---|---|---|---|---|
| password | all 8 protocols | hash | smb, winrm, mssql, rdp, ldap | ticket | smb, mssql, rdp, ldap |

- A hash is automatically **not** tried against ssh/ftp/vnc (they only do plaintext passwords).
- A ticket is automatically **not** tried against winrm/ssh/ftp/vnc (winrm's NetExec module has no Kerberos support, and ssh/ftp/vnc have none either).
- If you force an unsupported combo with `-m` (e.g. `-m ssh -H ...`), the tool
  tells you and, if nothing in your selection can work, exits with an error
  instead of silently wasting time on calls that can never succeed.

## Requirements
```bash
pipx install netexec
# or: pip install netexec
```
`nxc` (or `netexec`) must be on `PATH`.

## Usage
```
prospray.py -t TARGET (-u USER | -U USERFILE) (-p PASS | -P PASSFILE | -H HASH | -k CCACHE) [options]
```

| Flag | Meaning |
|---|---|
| `-t/--target` | IP, hostname, CIDR, or file of targets (passed straight to nxc) |
| `-u/--user` | single username |
| `-U/--userlist` | file of usernames |
| `-p/--password` | single password |
| `-P/--password-list` | file of passwords |
| `-H/--hash` | NTLM hash (`LM:NT` or NT-only) or any other hash nxc accepts (AES, etc.) |
| `-k/--ticket` | Kerberos ccache file for pass-the-ticket auth |
| `-m/--protocols` | comma list to restrict protocols (default: all 8) |
| `-v/--verbose` | show which protocol/mode is currently being tried (not failures) |
| `-c/--continue-on-success` | keep spraying remaining creds after a hit (`--continue-on-success` to nxc) |
| `--no-bruteforce` | pass `--no-bruteforce` straight to nxc |
| `--dry-run` | print the nxc commands without running them |
| `--extra ...` | everything after this flag is passed straight through to nxc (put it **last**) |

## Examples

Single user/password across everything, quiet unless something hits:
```bash
./prospray.py -t 10.10.10.10 -u jdoe -p 'Summer2024!'
```

Full spray with a userlist + passwordlist, verbose, keep going after hits:
```bash
./prospray.py -t targets.txt -U users.txt -P passwords.txt -v -c
```

NTLM hash, only against SMB/WinRM/MSSQL:
```bash
./prospray.py -t 10.10.10.10 -u admin -H aad3b435b51404eeaad3b435b51404ee:<nthash> -m smb,winrm,mssql
```

Pass-the-ticket:
```bash
./prospray.py -t dc01.corp.local -u svc_admin -k ticket.ccache
```

Non-standard port for one protocol (`--extra` must be the last flag):
```bash
./prospray.py -t 10.10.10.10 -u jdoe -p 'Summer2024!' -m ssh --extra --port 2222
```

## Tested
Verified against real local SSH (OpenSSH 9.6) and FTP (vsFTPd 3.0.5) services,
with NetExec 1.5.1:
- Correct credential (both SSH and FTP) → default mode prints exactly
  `[+] SSH    [DOMAIN    ] user:pass`, exit 0.
- Wrong credential (both protocols) → default mode prints nothing but the
  `[*] Finished ... ` progress marker, exit 1.
- `-v` → shows per-protocol/mode progress lines on stderr, no raw failure noise.
- Multi-user spray (the real intended use of `-c`: one password, several
  users, keep going past a hit) → correct on FTP.
- Auto-optimization (`-H`/`-k` skipping protocols that can't use them) →
  confirmed against the real targets, not just `--dry-run`.
- `--local-auth` is correctly appended for the SMB/WinRM/MSSQL re-run (confirmed via `--dry-run`, no SMB test service available in this sandbox).
- Full 8-protocol + 3 local-auth-rerun sweep completes in ~8s against closed ports (fails fast, no hangs).

### Known NetExec quirk this tool guards against
Testing a **password/hash list against a single user** with `-c`
(`--continue-on-success`) on **FTP** exposed a real bug in NetExec itself:
after the first correct password, the FTP module reuses the now-authenticated
connection for the remaining list entries instead of actually re-logging in,
so every password *after* the real one gets falsely reported as `[+]` too.
(SSH doesn't show this; not tested on every protocol.) This is a NetExec-side
issue, not something this wrapper causes - but since a false "valid credential"
is dangerous to trust during an engagement, `prospray` now automatically
re-verifies every hit with an isolated, single-credential nxc call whenever
that specific risky combo (`-c` + a password/hash **list**) is used, and
silently drops any hit that doesn't reverify. Confirmed fixed: re-running the
scenario that triggered it now correctly reports only the real credential.

## Output
- **Default**: no raw failure noise. You get exactly two kinds of lines:
  - `[+] SMB    [LOCAL-AUTH ] CORP\jdoe:Summer2024! (Pwn3d!)` for each hit.
  - `[*] Finished SMB (normal + local-auth), moving to next protocol: WINRM` after
    each protocol finishes, so a long spray isn't a silent black box — just
    progress, never a failed credential attempt.
- **`-v`**: additionally streams detailed `[verbose]` lines to stderr before each
  individual attempt (protocol + auth-mode + target), still never showing
  failed credential attempts or raw nxc noise.
- Exit code `0` if at least one valid credential was found, `1` otherwise.

## Credits
- Built on top of [NetExec](https://github.com/Pennyw0rth/NetExec) (`nxc`) by Pennyw0rth and contributors — all the actual protocol auth logic is theirs; this tool is just an orchestration layer around it.
- Idea/approach inspired by [nxc_spray](https://github.com/e-nzym3/nxc_spray) by e-nzym3.
