# Windows 0.2.0 hardware runbook

No step of this runbook has been run on real machines. Every cell is
pending.

The [Windows 0.2.0 design](windows-020.md) requires this hardware matrix
before Windows counts as supported. You need one Linux machine, called L
here, and one Windows machine, called W. Use release builds of one commit
on both. The steps were written against commit `2d70ec9`.

Each step gives the lines that `xfer` prints and its exit code. `xfer`
prints to stderr. A step passes only when every listed check holds. Record
anything else as a failure and keep the files. Do not repair state to make
a later step pass.

The bash blocks ran on one Linux machine against a release build, with a
local stand-in for SSH and for the other machine. The PowerShell blocks
were parsed, and the parts without a Windows-only command ran under
PowerShell 7 on Linux with stand-ins. The Windows lines and exit codes
were read from the code. No command here has run on Windows, under Windows
PowerShell 5.1 or through `sshd`.

## What the run covers

| Cell | Initiator | Command | Agent | Receiver |
| --- | --- | --- | --- | --- |
| LW-push | L | `xfer push FILE win:NAME` | W | W |
| LW-pull | L | `xfer pull win:NAME FILE` | W | L |
| WL-push | W | `xfer push FILE lin:NAME` | L | L |
| WL-pull | W | `xfer pull lin:NAME FILE` | L | W |

Only this run can answer these questions.

- Can `xfer.exe` drive `ssh.exe`, and do Windows `sshd` and its default
  shell carry the binary protocol in both directions? CI starts the Windows
  agent as a local child process and never through SSH.
- Does noninteractive SSH find `xfer` on each machine?
- Does a real Windows profile pass the ancestor ACL rule? Can an operator
  make a private directory with stock tools?
- Do a Linux peer and a Windows peer complete a transfer together? CI never
  connects the two.
- Do the 120-second deadlines of the Windows initiator and of the Windows
  agent end a stalled transfer in real time? CI shortens them.
- Does a virus scanner that opens new files disturb staging or the rename?
- Does an NTFS quota lower the free space that `xfer` reads, and does `xfer`
  exit with code 7 when the quota runs out? CI checks this with made-up
  numbers.
- How long does a copy take on the route? `xfer` prints no timings.

A release build cannot stop at a phase boundary and prints no chunk
indices. This run therefore cuts transfers by time and compares the bytes
on the wire. Five tests in `src/windows_volume/native/child.rs` cover the
exact points for the Windows receiver on `windows-latest`:

- `repaired_push_recovers_after_kill_between_intent_sync_and_rename`
- `pull_retries_failed_flushes_after_exit_at_rename`
- `pull_recovers_when_commit_cannot_flush_the_receipt`
- `repaired_push_is_complete_after_receiver_exits_on_lost_done`
- `racing_stage_renames_to_case_aliases_publish_only_one_file`

The run tests a quota for WL-pull only, on a disposable volume in step 12.
It does not test power loss. Windows promises recovery from process
interruption only.

## Before you start

Reserve about three and a half hours for the first run. That estimate is
untested.

1. Create one disposable standard account on each machine. The account is
   the initiator and the agent on its machine. Setup grants access to everyone
   who can log in to the account over SSH, and `xfer` writes `.xfer` and
   `.xfer-agent` into its home or profile. Step 12 also needs an
   administrator of W, who makes a volume and sets a quota.
2. Let each account log in to the other machine with a key and without a
   prompt. On L, `~/.ssh/config` defines `Host win`. On W,
   `%USERPROFILE%\.ssh\config` defines `Host lin`. Put both host keys in
   `known_hosts` first. `xfer` runs `ssh` with `BatchMode=yes` and
   `StrictHostKeyChecking=yes` and hides the output of `ssh`. A missing key
   or an unknown host key shows only as a failed exchange.
3. Install the Rust toolchain that `mise.toml` pins on both machines. W also
   needs the MSVC build tools. Install `b3sum` on both machines. It gives a
   BLAKE3 digest that does not come from `xfer`.
4. Check out the same commit on both machines and run
   `cargo build --locked --release`. Put `target/release/xfer` on the
   `PATH` that a noninteractive SSH session gets. Do the same for `b3sum`.
5. Keep 16 GiB free in each account. Step 12 needs up to 4 GiB more on the
   system drive of W.
6. Keep one terminal open on each machine. Use bash on L. Use a Windows
   PowerShell console on W, not the ISE. Run `script hw-linux.log` on L and
   `Start-Transcript hw-windows.txt` on W to record the session. If the
   transcript misses the lines that `xfer` prints, copy them from the
   console.

To learn whether an everyday Windows account can use `xfer`, run
`xfer setup --check` in it. The command creates nothing. The line
`xfer: setup: .xfer-agent: no configuration, run xfer setup --access with
the desired mode` means that the profile passed the ACL rule. The line
`xfer: setup: cannot verify ACL at …` means that the profile did not pass.

## Step 1: record the environment

Run these commands in the checkout of each machine.

On L:

```sh
git rev-parse HEAD
uname -sr
ssh -V
findmnt -no FSTYPE,TARGET -T "$HOME"
df -h "$HOME"
```

On W:

```powershell
git rev-parse HEAD
(Get-CimInstance Win32_OperatingSystem).Caption
(Get-CimInstance Win32_OperatingSystem).Version
ssh -V
(Get-Command ssh).Source
(Get-Item "$env:SystemRoot\System32\OpenSSH\sshd.exe").VersionInfo.ProductVersion
Get-Volume -DriveLetter ($env:USERPROFILE[0]) | Select-Object FileSystem, SizeRemaining
reg query HKLM\SOFTWARE\OpenSSH /v DefaultShell
Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled
```

Check that both commits match and that the Windows file system is `NTFS`.
`ssh` on W must be `System32\OpenSSH\ssh.exe`, the one `xfer.exe` starts.
Another `ssh` can use other keys and another `known_hosts`. An error from
`reg query` means that `sshd` uses the default shell, `cmd.exe`. Record
the route between the machines, such as wired LAN, Wi-Fi or VPN, and the
round-trip time from `ping`.

## Step 2: reach the other machine the way `xfer` does

On L:

```sh
ssh -T -oBatchMode=yes -oStrictHostKeyChecking=yes -oControlMaster=no -oControlPath=none win xfer; echo "exit $?"
ssh -T -oBatchMode=yes win b3sum --version
```

On W:

```powershell
& "$env:SystemRoot\System32\OpenSSH\ssh.exe" -T -oBatchMode=yes -oStrictHostKeyChecking=yes -oControlMaster=no -oControlPath=none lin xfer; "exit $LASTEXITCODE"
ssh -T -oBatchMode=yes lin b3sum --version
```

Each first command must print the usage line and `exit 2`. The usage line
starts with `xfer: usage: xfer push [--hash blake3:HEX | --dry-run]`. Each
second command must print a `b3sum` version. A host key failure, a
password prompt or a missing command fails this step. Fix the SSH
configuration or the `PATH` and repeat the step.

## Step 3: set up both accounts

Run `xfer setup --access read-create` on each machine and type `yes`.

On W, expect these lines and exit code 0:

```text
Account directory "C:\\Users\\NAME\\.xfer-agent"
No configuration. Grant read-create under root to everyone using this SSH account (read = download, create = upload new files).
Type yes to confirm, or press Enter to cancel.
Access: read-create
Setup verified.
```

If W prints `xfer: setup: cannot verify ACL at …` or
`xfer: setup: cannot open …` with exit code 9, the profile or one of its
ancestors fails the ACL rule. Record the line and the output of `icacls`
for `C:\`, `C:\Users` and the profile. Then stop. This account cannot run
`xfer` on W.

On L, expect these lines and exit code 0:

```text
Effective uid UID, account directory "/home/NAME/.xfer-agent"
No configuration. Grant read-create under root to everyone using this SSH account (read = download, create = upload new files).
Type yes to confirm, or press Enter to cancel.
Setup verified.
```

Run `xfer setup --check` on each machine. W prints the `Account directory`
line, `Access: read-create` and `Setup verified.` L prints the
`Effective uid` line, `Existing access: read-create` and
`Setup verified.` Both exit with code 0.

Run `xfer setup --import win` on L and `xfer setup --import lin` on W, and
type `yes`. The import on W is the first time `xfer.exe` starts `ssh.exe`.
Expect these lines and exit code 0, with the local path of each machine:

```text
SSH alias win, remote access read-create, local target "/home/NAME/.xfer/principals-HEX"
No local pair. Import IDs for win?
Type yes to confirm, or press Enter to cancel.
Setup verified.
```

If an import prints `xfer: setup: ALIAS: cannot import, check SSH and
remote xfer setup --check (REASON)` with exit code 9, record `REASON` and
stop. Run each import again. It must print the `SSH alias` line,
`Already imported, unchanged.` and `Setup verified.` without a prompt.

## Step 4: make the fixtures

On L:

```sh
mkdir -m 700 ~/xfer-hw && cd ~/xfer-hw
: > empty.bin
{ printf "$(printf '\\%03o' {0..255})"; printf '\r\n'; printf "$(printf '\\%03o' {255..0})"; } > allbytes.bin
head -c $((4 * 1024 * 1024 + 1)) /dev/urandom > chunk1.bin
head -c $((128 * 1024 * 1024 + 1)) /dev/urandom > mid.bin
head -c $((1024 * 1024 * 1024)) /dev/urandom > big.bin
for f in empty allbytes chunk1 mid big; do cp $f.bin ~/.xfer-agent/root/src-$f.bin; done
wc -c *.bin
```

On W, the directory for pulls must be private. That means the account owns
it, and its protected DACL has one entry that grants the account full
control and is not inherited. CI makes its fixtures the same way under
`pwsh.exe`.

```powershell
$dir = "$env:USERPROFILE\xfer-hw"
$root = "$env:USERPROFILE\.xfer-agent\root"
New-Item -ItemType Directory $dir | Out-Null
$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$acl = Get-Acl -LiteralPath $dir
$acl.SetOwner($user)
$acl.SetSecurityDescriptorSddlForm("D:P(A;;FA;;;$user)", 'Access')
Set-Acl -LiteralPath $dir -AclObject $acl
Set-Location $dir
```

```powershell
function New-RandomFile($name, [long]$size) {
    $random = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $file = [System.IO.File]::Create((Join-Path $PWD.Path $name))
    $buffer = New-Object byte[] (1MB)
    while ($size -gt 0) {
        $count = [int][Math]::Min($size, $buffer.Length)
        $random.GetBytes($buffer)
        $file.Write($buffer, 0, $count)
        $size -= $count
    }
    $file.Close()
}
[System.IO.File]::WriteAllBytes((Join-Path $PWD.Path 'empty.bin'), (New-Object byte[] 0))
[System.IO.File]::WriteAllBytes((Join-Path $PWD.Path 'allbytes.bin'), [byte[]]((0..255) + @(13, 10) + (255..0)))
New-RandomFile chunk1.bin (4MB + 1)
New-RandomFile mid.bin (128MB + 1)
New-RandomFile big.bin 1GB
foreach ($f in 'empty', 'allbytes', 'chunk1', 'mid', 'big') { Copy-Item "$f.bin" "$root\src-$f.bin" }
Get-ChildItem *.bin | Select-Object Name, Length
```

The sizes are 0, 514, 4194305, 134217729 and 1073741824 bytes on both
machines. `allbytes.bin` holds every byte value, a lone LF, a CR LF pair
and 0x1a, so text conversion in either shell breaks its digest.

Later steps name these directories.

| Machine | Work directory | Agent root |
| --- | --- | --- |
| L | `~/xfer-hw` | `~/.xfer-agent/root` |
| W | `%USERPROFILE%\xfer-hw` | `%USERPROFILE%\.xfer-agent\root` |

A push lands in the agent root of the other machine. A pull lands in the
work directory of the initiator. Stay in the work directory for every
later command.

## Step 5: dry-run every cell

List both trees on both machines before and after the dry-runs.

On L:

```sh
snap() { find ~/xfer-hw ~/.xfer ~/.xfer-agent -printf '%p %s %T@\n' | sort; }
snap > ~/hw-before.txt
xfer push --dry-run mid.bin win:lw-push-dry.bin; echo "exit $?"
xfer pull --dry-run win:src-mid.bin lw-pull-dry.bin; echo "exit $?"
```

On W:

```powershell
function Snap {
    Get-ChildItem -Recurse -Force $dir, "$env:USERPROFILE\.xfer", "$env:USERPROFILE\.xfer-agent" |
        ForEach-Object { "$($_.FullName) $($_.Length) $($_.LastWriteTimeUtc.Ticks)" } | Sort-Object
}
$before = Snap
xfer push --dry-run mid.bin lin:wl-push-dry.bin; "exit $LASTEXITCODE"
xfer pull --dry-run lin:src-mid.bin wl-pull-dry.bin; "exit $LASTEXITCODE"
```

Each of the four commands must print this line and exit with code 0:

```text
xfer: dry-run: size=134217729 access=allowed collision=none reuse=unknown
```

Then compare the trees. Both commands must print nothing.

```sh
snap | diff ~/hw-before.txt -
```

```powershell
Compare-Object $before (Snap)
```

## Step 6: copy every fixture in every cell

On L, for LW-push and LW-pull:

```sh
for f in empty allbytes chunk1 mid big; do
    h=$(b3sum --no-names $f.bin); SECONDS=0
    xfer push --hash blake3:$h $f.bin win:lw-push-$f.bin; echo "exit $?, $SECONDS s"
    [ -n "$h" ] && [ "$(ssh win b3sum --no-names .xfer-agent/root/lw-push-$f.bin | tr -d '\r')" = "$h" ] && echo "bytes match"
done
for f in empty allbytes chunk1 mid big; do
    h=$(ssh win b3sum --no-names .xfer-agent/root/src-$f.bin | tr -d '\r'); SECONDS=0
    xfer pull --hash blake3:$h win:src-$f.bin lw-pull-$f.bin; echo "exit $?, $SECONDS s"
    [ -n "$h" ] && [ "$(b3sum --no-names lw-pull-$f.bin)" = "$h" ] && echo "bytes match"
done
```

On W, for WL-push and WL-pull:

```powershell
foreach ($f in 'empty', 'allbytes', 'chunk1', 'mid', 'big') {
    $h = "$(b3sum --no-names "$f.bin")".Trim(); $t = Get-Date
    xfer push --hash "blake3:$h" "$f.bin" "lin:wl-push-$f.bin"; "exit $LASTEXITCODE, $([int]((Get-Date) - $t).TotalSeconds) s"
    if ($h -and "$(ssh lin "b3sum --no-names .xfer-agent/root/wl-push-$f.bin")".Trim() -eq $h) { 'bytes match' }
}
foreach ($f in 'empty', 'allbytes', 'chunk1', 'mid', 'big') {
    $h = "$(ssh lin "b3sum --no-names .xfer-agent/root/src-$f.bin")".Trim(); $t = Get-Date
    xfer pull --hash "blake3:$h" "lin:src-$f.bin" "wl-pull-$f.bin"; "exit $LASTEXITCODE, $([int]((Get-Date) - $t).TotalSeconds) s"
    if ($h -and "$(b3sum --no-names "wl-pull-$f.bin")".Trim() -eq $h) { 'bytes match' }
}
```

Each of the 20 copies must print these lines, with one job ID in both lines
and the digest that `b3sum` gave:

```text
xfer: job JOB
xfer: completed: job JOB blake3:DIGEST
exit 0, N s
bytes match
```

Record the seconds for `mid` and `big` in each cell. A Windows receiver
checkpoints after every 4 MiB chunk. The Linux receiver checkpoints after
eight chunks or one second. The two directions can therefore differ in
time. No `.lucifer-partial-` file may remain in a work directory or an
agent root.

## Step 7: refusals

Each command below must leave the named file as it was.

### Wrong hash

Use 64 `f` digits as the wrong digest.

| Cell | Command | Lines | Exit |
| --- | --- | --- | --- |
| LW-push | `xfer push --hash blake3:fff…f chunk1.bin win:lw-push-wrong.bin` | `xfer: push source does not match --hash` | 5 |
| LW-pull | `xfer pull --hash blake3:fff…f win:src-chunk1.bin lw-pull-wrong.bin` | `xfer: job JOB`, then `xfer: pull source does not match --hash` | 5 |
| WL-push | `xfer push --hash blake3:fff…f chunk1.bin lin:wl-push-wrong.bin` | `xfer: push source does not match --hash` | 5 |
| WL-pull | `xfer pull --hash blake3:fff…f lin:src-chunk1.bin wl-pull-wrong.bin` | `xfer: job JOB`, then `xfer: pull source does not match --hash` | 5 |

The push prints no job line. In each cell, the destination name and any
`.lucifer-partial-` file must be absent afterwards.

### Existing destination

The `chunk1` copies of step 6 are the existing files. A different source
makes a new job.

| Cell | Command | Lines | Exit |
| --- | --- | --- | --- |
| LW-push | `xfer push --dry-run allbytes.bin win:lw-push-chunk1.bin` | `xfer: push destination conflict` | 6 |
| LW-push | `xfer push allbytes.bin win:lw-push-chunk1.bin` | `xfer: job JOB`, then `xfer: push destination conflict` | 6 |
| LW-pull | `xfer pull --dry-run win:src-allbytes.bin lw-pull-chunk1.bin` | `xfer: pull destination conflict` | 6 |
| LW-pull | `xfer pull win:src-allbytes.bin lw-pull-chunk1.bin` | `xfer: job JOB`, then `xfer: pull destination conflict` | 6 |

Run the same four commands on W with `lin:` and the `wl-` names. After
each command, `b3sum` of the existing file must still give the `chunk1`
digest.

The push reads the exit code of `ssh` for one second. If the code arrives
later, the push prints `xfer: push exchange failed` and exits with code 4.
Record which line you saw.

Do not repeat the two copy commands. In the Linux rehearsal a repeat
printed an `unknown` line and exit code 4, even after the existing file was
removed. The README says the same about a destination that prevented
staging.

### Windows file system

Prepare three objects on W.

```powershell
New-Item -ItemType Directory "$root\shared" | Out-Null
cmd /c mklink /J "$root\jn" "$dir"
New-Item -ItemType Directory "$dir\plain" | Out-Null
```

| Where | Command | Lines | Exit |
| --- | --- | --- | --- |
| L | `xfer push --dry-run chunk1.bin win:shared/x.bin` | `xfer: cannot inspect push destination` | 9 |
| L | `xfer push --dry-run chunk1.bin win:jn/x.bin` | `xfer: cannot inspect push destination` | 9 |
| L | `xfer push --dry-run chunk1.bin win:LW-PUSH-CHUNK1.BIN` | `xfer: push destination conflict` | 6 |
| L | `xfer pull --dry-run win:SRC-CHUNK1.BIN lw-pull-alias.bin` | `xfer: cannot read pull source` | 9 |
| W | `xfer pull --dry-run lin:src-chunk1.bin plain\x.bin` | `xfer: cannot open pull destination` | 9 |

`shared` and `plain` are not private, because a new directory does not
inherit the single entry of its parent. Check that with `icacls`. `jn` is a
junction. The two upper-case names are case aliases of existing files. No
`x.bin` may appear in `shared`, in `plain` or in the work directory on W,
and `lw-pull-alias.bin` must be absent on L. Remove the junction with
`cmd /c rmdir "$root\jn"`.

## Step 8: interrupt and resume

Steps 8 to 11 use `mid.bin` and `src-mid.bin`. Set `half` to half of the
seconds that the `mid` copy of step 6 took in the cell. If that copy took
less than 10 seconds, use `big.bin` and `src-big.bin` in steps 8 to 11 for
that cell, with half of the seconds of the `big` copy. The seconds of
step 6 include hashing the source before the first byte crosses the wire.

Count the bytes on the interface that carries the route. Set `NIC` on L
and `$nic` on W to the name of that interface.

On L:

```sh
sent() { cat /sys/class/net/$NIC/statistics/tx_bytes; }
received() { cat /sys/class/net/$NIC/statistics/rx_bytes; }
cut() {
    local victim=$1; shift
    xfer "$@" &
    sleep "$half"
    case $victim in
        link | damage) pkill -KILL -f -- '-- win xfer agent --stdio' ;;
        agent) ssh win "taskkill /F /IM xfer.exe" ;;
        initiator) kill -KILL $! ;;
    esac
    wait $!; echo "exit $?"
}
```

On W:

```powershell
$err = Join-Path ([System.IO.Path]::GetTempPath()) 'xfer-err.txt'
function Sent { (Get-NetAdapterStatistics -Name $nic).SentBytes }
function Received { (Get-NetAdapterStatistics -Name $nic).ReceivedBytes }
function Cut($victim) {
    $p = Start-Process xfer -ArgumentList $args -NoNewWindow -PassThru -RedirectStandardError $err
    $null = $p.Handle
    Start-Sleep -Seconds $half
    switch ($victim) {
        { $_ -in 'link', 'damage' } {
            Get-CimInstance Win32_Process -Filter "Name = 'ssh.exe'" |
                Where-Object CommandLine -like '*xfer agent --stdio*' |
                ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
        }
        'agent' { ssh lin "pkill -KILL -x xfer" }
        'initiator' { Stop-Process -Id $p.Id -Force }
    }
    $p.WaitForExit()
    Get-Content $err
    "exit $($p.ExitCode)"
}
```

The kill commands end every `xfer` process of the account on that machine.
Run one copy at a time.

Do the following for each cell and for each victim `V` of `link`, `agent`,
`initiator` and `damage`. The examples are for LW-push and WL-pull.

1. Cut the copy.

   ```sh
   cut V push mid.bin win:lw-push-cut-V.bin
   ```

   ```powershell
   Cut V pull lin:src-mid.bin wl-pull-cut-V.bin
   ```

   For `link`, `agent` and `damage`, expect `xfer: job JOB`, then
   `xfer: push exchange failed` or `xfer: pull exchange failed`, and exit
   code 4. On L, the line `xfer: transfer progress timeout after 120s` can
   come first. A push that was cut after its last chunk prints
   `xfer: unknown: push completion unconfirmed` and exits with code 4. For
   `initiator`, expect the job line only. The exit code that follows comes
   from the kill.
2. List the receiver directory and its `.lucifer` directory on the
   receiving machine. Use `ls -la DIRECTORY DIRECTORY/.lucifer` on L and
   `Get-ChildItem -Force DIRECTORY, DIRECTORY\.lucifer` on W. The final
   name must be absent. One `.lucifer-partial-` file with 32
   hexadecimal digits must exist. Record its size. `.lucifer` must hold
   `job-JOB`. Otherwise the cut missed the transfer. Record that and repeat
   step 1 with a fresh name and another delay.
3. For `damage` only, overwrite 16 bytes of the stage in place on the
   receiving machine.

   ```sh
   dd if=/dev/urandom of="$(ls -d DIRECTORY/.lucifer-partial-*)" bs=1 count=16 seek=4096 conv=notrunc
   ```

   ```powershell
   $stage = Get-ChildItem -Force DIRECTORY -Filter '.lucifer-partial-*'
   $bytes = New-Object byte[] 16
   [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
   $stream = [System.IO.File]::Open($stage.FullName, 'Open', 'ReadWrite')
   $null = $stream.Seek(4096, 'Begin'); $stream.Write($bytes, 0, 16); $stream.Close()
   ```

4. Repeat the same copy command and count the bytes. Use `sent` for a push
   and `received` for a pull.

   ```sh
   b=$(sent); xfer push mid.bin win:lw-push-cut-V.bin; echo "exit $?, $(( $(sent) - b )) bytes"
   ```

   ```powershell
   $b = Received; xfer pull lin:src-mid.bin wl-pull-cut-V.bin; "exit $LASTEXITCODE, $((Received) - $b) bytes"
   ```

   Expect `xfer: job JOB` with the job ID of step 1, then
   `xfer: completed: job JOB blake3:DIGEST`, and exit code 0. `DIGEST` and
   `b3sum` of the final file must equal the digest of the source. No
   `.lucifer-partial-` file may remain. The byte count must be well below
   the fixture size. In the Linux rehearsal it was the fixture size minus
   the stage size. Some reruns sent one 4 MiB chunk more, and every rerun
   after `damage` did. A count as large as the fixture means that the copy
   started over. Repeat on a quiet link before you record that as a
   failure.

If step 4 prints only the `completed` line, the cut landed after
publication. Record that and repeat the victim with a fresh name and a
shorter delay.

## Step 9: ask for the result again

Use the `cut-link` copies of step 8, with the same file names. Another
source name would start a new job. Record the identity of each final file
first. Use `stat -c '%i %Y %s' FILE` on L and
`fsutil file queryfileid FILE` on W. If `fsutil` asks for an elevated
prompt, use `(Get-Item FILE).CreationTimeUtc.Ticks`.

1. For the two push cells, move the source away, repeat the push and move
   the source back.

   ```sh
   mv mid.bin mid.away; xfer push mid.bin win:lw-push-cut-link.bin; echo "exit $?"; mv mid.away mid.bin
   ```

   ```powershell
   Rename-Item mid.bin mid.away; xfer push mid.bin lin:wl-push-cut-link.bin; "exit $LASTEXITCODE"; Rename-Item mid.away mid.bin
   ```

2. For the two pull cells, repeat the pull.

Each command must print `xfer: completed: job JOB blake3:DIGEST` with the
job ID and digest of step 8, print no `xfer: job` line, and exit with code
0. The identity of the final file must not change.

## Step 10: deadlines in real time

1. On W, pull from L and stop the agent on L.

   ```powershell
   $p = Start-Process xfer -ArgumentList 'pull', 'lin:src-mid.bin', 'wl-pull-stall.bin' -NoNewWindow -PassThru -RedirectStandardError $err
   $null = $p.Handle
   Start-Sleep -Seconds $half
   ssh lin "pkill -STOP -x xfer"; $t = Get-Date
   $p.WaitForExit(); Get-Content $err; "exit $($p.ExitCode) after $([int]((Get-Date) - $t).TotalSeconds) s"
   ssh lin "pkill -KILL -x xfer"
   ```

   Expect `xfer: job JOB`, then `xfer: pull exchange failed`, and
   `exit 4 after N s` with `N` between 120 and 135. The Windows initiator
   does not name the deadline. About 30 seconds means that the stop came
   before the transfer began. Start again with a fresh name and a longer
   delay. Then repeat the pull. It must complete with the same job ID and
   exit code 0.
2. On L, push to W and stop the initiator.

   ```sh
   xfer push mid.bin win:lw-push-stall.bin & sleep "$half"; kill -STOP $!; s=$(date +%s)
   while pgrep -f -- '-- win xfer agent --stdio' > /dev/null && [ $(( $(date +%s) - s )) -lt 300 ]; do sleep 1; done
   echo "the agent gave up after $(( $(date +%s) - s )) s"
   kill -CONT $!; wait $!; echo "exit $?"
   ```

   Expect a time between 120 and 135 seconds. 300 seconds means that the
   Windows agent did not give up. A shorter time means that the stop came
   before the transfer began. Start again with a fresh name and a longer
   delay. Then expect `xfer: push exchange failed` and `exit 4`. The line
   `xfer: transfer progress timeout after 120s` can come first. Then repeat
   the push. It must complete with the same job ID and exit code 0.

## Step 11: create the final name while the copy runs

Start a copy to a new name. After `half` seconds, create that name on the
receiving machine. Run one copy at a time. Set `half` for the cell of that
copy first, as in step 8.

On L, for LW-push and LW-pull:

```sh
xfer push mid.bin win:lw-push-raced.bin & sleep "$half"; ssh win "echo sentinel > .xfer-agent\root\lw-push-raced.bin"; wait $!; echo "exit $?"
xfer pull win:src-mid.bin lw-pull-raced.bin & sleep "$half"; echo sentinel > lw-pull-raced.bin; wait $!; echo "exit $?"
```

On W, for WL-push and WL-pull:

```powershell
function Race($sentinel) {
    $p = Start-Process xfer -ArgumentList $args -NoNewWindow -PassThru -RedirectStandardError $err
    $null = $p.Handle
    Start-Sleep -Seconds $half
    & $sentinel
    $p.WaitForExit()
    Get-Content $err
    "exit $($p.ExitCode)"
}
Race { ssh lin "echo sentinel > .xfer-agent/root/wl-push-raced.bin" } push mid.bin lin:wl-push-raced.bin
Race { Set-Content wl-pull-raced.bin sentinel } pull lin:src-mid.bin wl-pull-raced.bin
```

Each copy prints `xfer: job JOB` first. A pull must then print
`xfer: pull destination conflict` and exit with code 6. A push must then
print one of these lines. Record which one.

| Line | Exit | When |
| --- | --- | --- |
| `xfer: push destination conflict` | 6 | the exit code of `ssh` arrived within one second |
| `xfer: push exchange failed` | 4 | the receiver stopped during the copy, and its exit code came later or not at all, or a write to `ssh` failed first |
| `xfer: unknown: push completion unconfirmed` | 4 | the receiver found the name at the rename |

A Windows receiver looks for the final name at every chunk. The Linux
receiver finds it at the rename. A copy that passes prints no `completed`
line.

After the copy ends, read the final name on the receiving machine. Use
`cat DIRECTORY/NAME` on L and `Get-Content DIRECTORY\NAME` on W, with the
receiver directory of step 8. The command must print `sentinel`. Record
any other content, or a missing name, as a failure. Then list that
directory with the command of item 2 in step 8. One `.lucifer-partial-`
file must remain.

If the final name prints `sentinel` and no `.lucifer-partial-` file
remains, compare the last line of the copy and its exit code with this
table. A row that matches means that the sentinel missed the copy. Record
the miss and start again with a fresh name and the delay of that row. Do
not repeat a copy under the same name.

| Line | Exit | Miss | Next delay |
| --- | --- | --- | --- |
| `xfer: completed: job JOB blake3:DIGEST` | 0 | the copy ended first, and the sentinel command overwrote the published file | shorter |
| `xfer: pull destination conflict` | 6 | the sentinel came before staging | longer |
| `xfer: push destination conflict` | 6 | the sentinel came before staging | longer |
| `xfer: push exchange failed` | 4 | the sentinel came before staging | longer |

Record every other line or exit code as a failure. A `completed` line
with a `.lucifer-partial-` file left is a failure too.

## Step 12: a quota on a disposable volume

This step covers WL-pull. A pull can write to any NTFS volume of W. The
agent root always lies in the profile, and `xfer` refuses junctions and
mount points, so a push to W cannot reach a disposable volume. A quota for
LW-push stays untested.

The volume is a virtual disk of 4 GiB. Every copy fits on it, so only the
quota can stop a copy. The quota is one and a half times the fixture. Set
these values in both consoles of this step. If step 8 switched WL-pull to
`big.bin`, use `'big'`, `1536MB` and `768MB`.

```powershell
$copy = 'mid'; $limit = 192MB; $filler = 96MB
```

1. Open an elevated Windows PowerShell as an administrator of W. The drive
   letter `Q` must be free. Set `$name` to the disposable account of W.

   ```powershell
   $name = 'NAME'
   $disk = "$env:SystemDrive\xfer-quota.vhdx"
   $commands = "$env:TEMP\xfer-quota.txt"
   "create vdisk file=`"$disk`" maximum=4096 type=expandable",
       'attach vdisk',
       'create partition primary',
       'format quick fs=ntfs label=xfer-quota',
       'assign letter=Q' | Set-Content -Encoding ascii $commands
   if ($limit -and -not [System.IO.Directory]::Exists('Q:\')) {
       diskpart /s $commands
       if ([System.IO.Directory]::Exists('Q:\')) {
           fsutil quota enforce Q:
           fsutil quota modify Q: ($limit / 2) $limit "$env:COMPUTERNAME\$name"
           fsutil quota query Q:
       }
   }
   ```

   The block runs `diskpart` only if `$limit` is set in this console and
   `Q:` is free. It sets the quota only if `diskpart` made `Q:`. If the
   query does not print, stop and find the cause. The query must show that
   quotas are enforced, and it must list the account with the limit in
   bytes. That is 201326592 for `192MB` and 1610612736 for `1536MB`. If
   `fsutil` prints hexadecimal numbers, these are 0xc000000 and 0x60000000.
2. Go back to the console of the disposable account. Make a private
   directory on the volume and read the free space that the account sees.
   `$user` comes from step 4. Unlike step 4, this block writes only the
   access list. The account owns a directory that it creates, and it may
   lack the right to write the owner on a new volume.

   ```powershell
   $quotaDir = 'Q:\xfer-hw'
   New-Item -ItemType Directory $quotaDir | Out-Null
   $acl = Get-Acl -LiteralPath $quotaDir
   $acl.SetSecurityDescriptorSddlForm("D:P(A;;FA;;;$user)", 'Access')
   (Get-Item -LiteralPath $quotaDir).SetAccessControl($acl)
   Set-Location $quotaDir
   New-Object System.IO.DriveInfo 'Q' | Select-Object AvailableFreeSpace, TotalFreeSpace
   ```

   `AvailableFreeSpace` must not exceed the limit. `TotalFreeSpace` must be
   above 3 GiB, which is 3221225472. If the two are equal, the quota does
   not hold for this account. Record that as a failure, run
   `Set-Location $dir` and end this step.
3. Pull a file that fits.

   ```powershell
   xfer pull lin:src-chunk1.bin wl-quota-fits.bin; "exit $LASTEXITCODE"
   ```

   Expect `xfer: job JOB`, then `xfer: completed: job JOB blake3:DIGEST`,
   and exit code 0.
4. Take half of the quota with a filler, then pull a file that no longer
   fits.

   ```powershell
   function Add-Filler {
       $file = [System.IO.File]::Create((Join-Path $PWD.Path 'filler.bin'))
       try { $file.SetLength($filler) } finally { $file.Close() }
   }
   Add-Filler
   xfer pull "lin:src-$copy.bin" wl-quota-refused.bin; "exit $LASTEXITCODE"
   Get-ChildItem -Force | Select-Object Name, Length
   Remove-Item filler.bin
   ```

   Expect exit code 7 after `xfer: job JOB` and `xfer: insufficient space`.
   The list must show neither `wl-quota-refused.bin` nor a
   `.lucifer-partial-` file. Do not repeat this copy. In a Linux rehearsal
   on a small file system, a repeat printed an `unknown` line and exit code
   4, even after the space was free again.
5. Let the quota run out during a copy. `Race` comes from step 11. Set
   `$half` for WL-pull, as in step 8.

   ```powershell
   Race { Add-Filler } pull "lin:src-$copy.bin" wl-quota-cut.bin
   Get-ChildItem -Force | Select-Object Name, Length
   ```

   Expect exit code 7 after `xfer: job JOB` and `xfer: insufficient space`.
   `wl-quota-cut.bin` must be absent. One `.lucifer-partial-` file must
   remain. Record its size. If the list shows no `.lucifer-partial-` file,
   compare the last line of the copy with this table. A row matches only
   with its sign. A row that matches means that the filler missed the
   copy.

   | Line | Exit | Sign | Miss | Next delay |
   | --- | --- | --- | --- | --- |
   | `xfer: insufficient space` | 7 | `Get-ChildItem -Force .lucifer` lists no `job-JOB` for this job | the filler came before staging | longer |
   | `xfer: completed: job JOB blake3:DIGEST` | 0 | `Add-Filler` printed an error and `filler.bin` has 0 bytes | the filler came too late | shorter |

   Record a row without its sign as a failure. A copy that completes
   although the filler fit shows that the quota did not stop the copy. A
   missing stage file with `job-JOB` present shows that the stage was lost.

   After a miss, remove `filler.bin` and any completed copy. Start again
   with a fresh name and the delay of that row. Use the fresh name in items
   6 and 7 too. If the first row matches three times in a row although the
   delay grew each time, record a failure. `xfer` may then fail before the
   filler runs.
6. Leave the filler in place and repeat the copy.

   ```powershell
   xfer pull "lin:src-$copy.bin" wl-quota-cut.bin; "exit $LASTEXITCODE"
   ```

   Expect `xfer: job JOB` with the job ID of item 5, then
   `xfer: unknown: insufficient space for pull recovery`, and exit code 7.
   The `.lucifer-partial-` file must remain. The Linux initiator prints no
   job line here. The Windows line order was read from the code.
7. Remove the filler and repeat the copy.

   ```powershell
   Remove-Item filler.bin
   xfer pull "lin:src-$copy.bin" wl-quota-cut.bin; "exit $LASTEXITCODE"
   b3sum --no-names wl-quota-cut.bin
   Get-ChildItem -Force | Select-Object Name, Length
   Set-Location $dir
   ```

   Expect `xfer: job JOB` with the job ID of item 5, then
   `xfer: completed: job JOB blake3:DIGEST`, and exit code 0. `DIGEST` and
   the output of `b3sum` must equal the digest of the source in step 6. No
   `.lucifer-partial-` file may remain.
8. If every item passed, remove the volume in the elevated console.
   Otherwise keep it and `xfer-quota.vhdx` for diagnosis.

   ```powershell
   "select vdisk file=`"$disk`"", 'detach vdisk' | Set-Content -Encoding ascii $commands
   diskpart /s $commands
   Remove-Item $disk, $commands
   ```

Record any other line as a failure. The line `xfer: cannot store pull` with
exit code 9 means that Windows reported the quota with an error that `xfer`
does not count as missing space. In item 6 that error shows as
`xfer: unknown: pull completion unconfirmed` with exit code 4.

If this step ends before the `Set-Location $dir` of item 7, run that
command in the console of the disposable account before step 13.

## Step 13: read-only policy

Move the read-create state aside on both machines.

```sh
mv ~/.xfer-agent ~/.xfer-agent.read-create; mv ~/.xfer ~/.xfer.read-create
```

```powershell
Rename-Item "$env:USERPROFILE\.xfer-agent" .xfer-agent.read-create
Rename-Item "$env:USERPROFILE\.xfer" .xfer.read-create
```

Run `xfer setup --access read` on both machines and both imports again,
as in step 3. Copy `chunk1.bin` into each new agent root as
`src-chunk1.bin`. Then run these commands on L, and the same commands on W
with `lin:` and the `wl-` names.

| Command | Lines | Exit |
| --- | --- | --- |
| `xfer push --dry-run chunk1.bin win:lw-push-denied.bin` | `xfer: push denied` | 3 |
| `xfer push chunk1.bin win:lw-push-denied.bin` | `xfer: job JOB`, then `xfer: push preparation failed` | 4 |
| `xfer pull win:src-chunk1.bin lw-pull-readonly.bin` | `xfer: job JOB`, then `xfer: completed: job JOB blake3:DIGEST` | 0 |

The denied name must be absent in the agent root.

## Step 14: results and cleanup

Write `pass`, `fail` or `not run` in each cell, and attach both session
records.

| Step | LW-push | LW-pull | WL-push | WL-pull |
| --- | --- | --- | --- | --- |
| 5 dry-run | | | | |
| 6 `empty`, `allbytes`, `chunk1` | | | | |
| 6 `mid`, `big`, with seconds | | | | |
| 7 wrong hash | | | | |
| 7 existing destination | | | | |
| 8 `link` | | | | |
| 8 `agent` | | | | |
| 8 `initiator` | | | | |
| 8 `damage` | | | | |
| 9 result again | | | | |
| 11 final name during the copy | | | | |
| 12 quota | not run | n/a | n/a | |
| 13 read-only | | | | |

Record steps 2, 3, the Windows file system rows of step 7 and both parts
of step 10 once each.

If every row is explained, remove `xfer-hw`, `.xfer`, `.xfer-agent` and
the two `.read-create` directories from both disposable accounts. Also
remove `~/hw-before.txt` on L and the file that `$err` names on W. Keep
the session records. Otherwise keep everything for diagnosis and say which
rows the files belong to.
