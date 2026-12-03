# DA005: optional bounded guest Zeek snapshot export

Operator must review and install the root-owned helper manually on the
authorized Ubuntu VM. Neither this guide nor the Python script automatically
changes sudoers, VMware, or Zeek configuration.

The sudoers empty-argument marker (`""`) denies every argument to the helper.
The root-owned lock resides in /run, not a potentially writable /run/lock.
The helper accepts no arguments. It reads only
/opt/zeek/logs/current/conn.log (max 15 MiB), stores a temporary copy under
root-private /run, then drops privileges to write a new file under
/home/da005/da005-private-logs. Concurrent invocation and filename collision
are rejected; 100 snapshots per directory is the cap. Guest SHA-256 and
downloaded SHA-256 are checked for agreement, not independent provenance.

Never grant NOPASSWD: ALL or chmod 777 on Zeek logs. The sudo rule must
permit precisely /usr/local/sbin/da005-export-zeek-snapshot. Installing
privileged helpers increases risk, so inspect the complete source first.

## Windows CRLF regression and mandatory syntax gate

On a Windows 11 checkout with Git core.autocrlf=true the shell helper may
contain CRLF. SCP preserves these bytes; Ubuntu Bash then reports
"syntax error: unexpected end of file" around the final source line. The
repository now pins LF with .gitattributes, but files transferred before this
fix must be normalized and checked independently. A matching hash proves
transfer integrity, **not** Bash parseability.

If the staged file on Ubuntu previously failed bash -n, repair the
**unprivileged staging copy only**, not the root-owned executable:

~~~bash
sed -i 's/\r$//' /home/da005/da005-export-zeek-snapshot.stage
bash -n /home/da005/da005-export-zeek-snapshot.stage
sha256sum /home/da005/da005-export-zeek-snapshot.stage
~~~

For the source at PR #429, the expected Linux LF SHA-256 is:
5a19c99a744e4592d6ffc7d9bc1985fe49f66b3f7f36b8e5370d391598f921c1

Do NOT execute an installed script when bash -n fails. Only after both
syntax and digest match should the operator replace the root-owned
/usr/local/sbin script with sudo install, revalidate bash -n at the
installed path, and ensure visudo -c succeeds. The sudoers entry grants
a bounded command but cannot validate Bash contents by itself.

## First: install helper, once

Windows PowerShell at . (each line is a separate command):

~~~powershell
Set-Location (git rev-parse --show-toplevel)
$key = Join-Path $HOME ".ssh\id_ed25519_da005"
$known = Join-Path $HOME ".ssh\known_hosts"
$helper = ".\scripts\guest\da005-export-zeek-snapshot.sh"
Get-FileHash $helper -Algorithm SHA256
scp -F none -i $key -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$known" $helper da005@192.168.77.20:/home/da005/da005-export-zeek-snapshot.stage
~~~

Ubuntu da005 SSH terminal:

~~~bash
cat /home/da005/da005-export-zeek-snapshot.stage
sudo install -o root -g root -m 0755 /home/da005/da005-export-zeek-snapshot.stage /usr/local/sbin/da005-export-zeek-snapshot
sudo bash -n /usr/local/sbin/da005-export-zeek-snapshot
sudo stat -c '%U:%G %a %n' /usr/local/sbin/da005-export-zeek-snapshot
printf '%s\n' 'da005 ALL=(root) NOPASSWD: /usr/local/sbin/da005-export-zeek-snapshot ""' | sudo tee /etc/sudoers.d/da005-zeek-export >/dev/null
sudo chown root:root /etc/sudoers.d/da005-zeek-export
sudo chmod 0440 /etc/sudoers.d/da005-zeek-export
sudo visudo -cf /etc/sudoers.d/da005-zeek-export
sudo visudo -c
~~~

Proceed only when root ownership and both sudoers tests succeed. Test the
helper once; this only copies an existing Zeek log, without generating probes:

~~~bash
sudo -n /usr/local/sbin/da005-export-zeek-snapshot
~~~

Expected stdout: exactly one DA005_ZEEK_SNAPSHOT_V1 line containing the
generated filename and a lowercase 64-hex SHA-256.

## If the helper exits 66 with no snapshot output

The guest helper only exports the **currently active** Zeek
/opt/zeek/logs/current/conn.log. If Zeek rotated the earlier log and
no new finished connection has been logged, current/conn.log may not
exist. The helper correctly refuses to copy an arbitrary archived log;
this is a readiness condition, not SSH or sudoers failure.

Read-only checks on Ubuntu (no firewall/service/network changes):

~~~bash
sudo /opt/zeek/bin/zeekctl status
sudo ls -ld /opt/zeek/logs/current
sudo ls -la /opt/zeek/logs/current
sudo test -f /opt/zeek/logs/current/conn.log && echo ZEEK_CURRENT_CONN_PRESENT || echo ZEEK_CURRENT_CONN_MISSING
stat -c '%U:%G %a %n' /home/da005/da005-private-logs
~~~

Do NOT chmod Zeek logs or copy a stale archived log simply to make an
empty/new session pass. If Zeek is running and isolation was manually
verified, an authorized short benign TCP connection from the Windows
VMnet2 address to the Ubuntu guest can create a new Zeek conn.log flow.
After its close/flush, independently re-check the current source and
only then run the helper again. The helper never generates traffic.

The new Windows collector distinguishes the precise guest stderr marker
DA005_ZEEK_CURRENT_LOG_NOT_READY with a static, safe explanation and
does not run SCP after that refusal. In the original helper version
the same missing source returned 66 silently.

## Windows: one command to export then transfer after Zeek flushes

Use the command below only after manual Host-only isolation review:

~~~powershell
Set-Location (git rev-parse --show-toplevel)
$python = ".\.venv\Scripts\python.exe"
& $python scripts/export_and_fetch_zeek_hostonly.py --host "192.168.77.20" --cidr "192.168.77.0/24" --user "da005" --known-hosts (Join-Path $HOME ".ssh\known_hosts") --identity-file (Join-Path $HOME ".ssh\id_ed25519_da005") --output-dir "$HOME/DA005-private\captures" --execute --operator-confirmed-hostonly
if ($LASTEXITCODE -ne 0) { throw "GUEST_EXPORT_OR_SCP_FAILED" }
~~~

Without both execution/confirmation switches, the Python command does NOT
connect. Check the log and receipt with verify_vmware_snapshot_bundle.py.
The helper cannot prove that newly exported Zeek flows contain all preceding
Red probes or that a Blue model detected an attack.

This command automates export plus SCP only. It has intentionally not been
wired to operator profile v3 or One-Click GUI until actual VMware acceptance.
No labeled Zeek Blue model, SOC alerts, or operational attack detection are
created by this enhancement.

## Rollback

The operator may remove only /etc/sudoers.d/da005-zeek-export and the
installed root-owned /usr/local/sbin/da005-export-zeek-snapshot after
independent review. Do not delete original Zeek captures or receipts.
