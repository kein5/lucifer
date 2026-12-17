#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
xfer=${1:-$root/target/debug/xfer}
[[ $xfer == /* ]] || xfer=$PWD/$xfer
[[ -f $xfer && -x $xfer ]] || { echo "openssh: no executable at $xfer" >&2; exit 1; }
if ! ssh=$(command -v ssh) || ! sshd=$(PATH=$PATH:/usr/sbin:/usr/local/sbin command -v sshd); then
    echo 'openssh: needs the OpenSSH ssh and sshd programs' >&2
    exit 1
fi
if (( EUID == 0 )); then
    echo 'openssh: run as a non-root user' >&2
    exit 1
fi
user=$(id -un)

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
[[ $tmp$ssh$sshd =~ ^[[:alnum:]/._-]+$ ]] || { echo "openssh: unsafe path under $tmp" >&2; exit 1; }

ssh-keygen -q -t ed25519 -N '' -C xfer-host -f "$tmp/host_key"
ssh-keygen -q -t ed25519 -N '' -C xfer-client -f "$tmp/client_key"
echo "xfer-openssh-test $(<"$tmp/host_key.pub")" >"$tmp/known_hosts"
echo "restrict,command=\"$tmp/peer\" $(<"$tmp/client_key.pub")" >"$tmp/authorized_keys"

cat >"$tmp/peer" <<EOF
#!/bin/bash
if [[ \$SSH_ORIGINAL_COMMAND != 'xfer agent --stdio' ]]; then
    printf 'unexpected command %q\n' "\$SSH_ORIGINAL_COMMAND" >$tmp/peer.status
    exit 97
fi
timeout -k 2 15 $(printf %q "$xfer") agent --stdio
status=\$?
echo "\$status" >$tmp/peer.status
exit "\$status"
EOF

cat >"$tmp/sshd_config" <<EOF
HostKey $tmp/host_key
AuthorizedKeysFile $tmp/authorized_keys
AllowUsers $user
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
PidFile none
PermitTTY no
AllowTcpForwarding no
X11Forwarding no
LoginGraceTime 10
EOF

cat >"$tmp/ssh_config" <<EOF
Host lab
    User $user
    HostKeyAlias xfer-openssh-test
    ProxyCommand $sshd -i -f $tmp/sshd_config -E $tmp/sshd.log
    IdentityFile $tmp/client_key
    IdentitiesOnly yes
    IdentityAgent none
    UserKnownHostsFile $tmp/known_hosts
    GlobalKnownHostsFile /dev/null
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    UpdateHostKeys no
    StdinNull yes
    SessionType none
    RemoteCommand pwd
Host *
    ProxyCommand /bin/false
EOF

mkdir "$tmp/bin"
printf '#!/bin/sh\nexec %s -F %s "$@"\n' "$ssh" "$tmp/ssh_config" >"$tmp/bin/ssh"
chmod +x "$tmp/peer" "$tmp/bin/ssh"

echo 'xfer: unpublished: file transfer is unavailable in this build' >"$tmp/expected"

prove() {
    rm -f -- "$tmp/peer.status" "$tmp/sshd.log"
    local status=0 peer
    (cd "$tmp" && timeout -k 2 20 env -i PATH="$tmp/bin" HOME="$tmp" "$xfer" "$@") \
        >"$tmp/stdout" 2>"$tmp/stderr" || status=$?
    peer=$(cat "$tmp/peer.status" 2>/dev/null || echo 'did not run')
    if [[ $status != 8 || -s $tmp/stdout || $peer != 0 ]] ||
        ! cmp -s "$tmp/expected" "$tmp/stderr"; then
        echo "openssh: FAIL xfer $*: exit $status, $(wc -c <"$tmp/stdout") stdout bytes, peer $peer" >&2
        cat "$tmp/stderr" "$tmp/sshd.log" >&2 2>/dev/null || true
        exit 1
    fi
    echo "openssh: ok xfer $*"
}

prove push ./local.txt lab:in/file.txt
prove pull lab:in/file.txt ./local.txt
