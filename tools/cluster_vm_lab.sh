#!/usr/bin/env bash
set -euo pipefail

gateway="$(realpath "$1")"
root_dir="$(cd "$(dirname "$0")/.." && pwd)"
results="$root_dir/test-results/cluster-vm"
work="$(mktemp -d)"
bridge=np-raft-br
rule_table=np_raft_lab
mkdir -p "$results"
cleanup() {
    for f in "$work"/vm-*.pid; do
        if [[ -s "$f" ]]; then
            kill -KILL "$(cat "$f")" 2>/dev/null || true
        fi
    done
    if [[ -f "$work/owned-rules" ]]; then nft delete table bridge "$rule_table" 2>/dev/null || true; fi
    if [[ -f "$work/owned-bridge" ]]; then ip link del "$bridge" 2>/dev/null || true; fi
    for n in 1 2 3; do
        if [[ -f "$work/owned-tap-$n" ]]; then ip tuntap del "np-raft-vm$n" mode tap 2>/dev/null || true; fi
    done
    rm -rf -- "$work"
}
trap cleanup EXIT
umask 077

kernel="$(find /boot -maxdepth 1 -name 'vmlinuz-*-generic' | sort -V | tail -1)"
[[ -n "$kernel" && -f "$kernel" ]]
version="${kernel##*/vmlinuz-}"
init="$work/initroot"
mkdir -p "$init"/{bin,dev,proc,sys,data,etc} "$init/lib/modules/$version"
cp "$(command -v busybox)" "$init/bin/busybox"
for driver in virtio_pci virtio_net virtio_blk ext4; do
    modprobe -S "$version" --show-depends "$driver" | while read -r action module _; do
        if [[ "$action" != insmod ]]; then continue; fi
        destination="$init/lib/modules/$version/${module##*/}"
        case "$module" in
            *.zst) zstd -q -d -c "$module" > "${destination%.zst}" ;;
            *.xz) xz -d -c "$module" > "${destination%.xz}" ;;
            *.gz) gzip -d -c "$module" > "${destination%.gz}" ;;
            *) cp "$module" "$destination" ;;
        esac
    done
done
for map in modules.builtin modules.builtin.modinfo modules.order; do
    if [[ -f "/lib/modules/$version/$map" ]]; then cp "/lib/modules/$version/$map" "$init/lib/modules/$version/"; fi
done
depmod -b "$init" "$version"
pkg="$work/rqlite.tar.gz"
curl --retry 3 --fail --silent --show-error --location \
    'https://github.com/rqlite/rqlite/releases/download/v10.8.1/rqlite-v10.8.1-linux-amd64-musl.tar.gz' -o "$pkg"
echo "006479e6a1716765f272b1432149f35dc5ee605ed57db6e880e62a6bfd3a2f15  $pkg" | sha256sum --check
tar --extract --gzip --file "$pkg" --wildcards --strip-components=1 --directory "$init/bin" '*/rqlited'
# Include the musl loader only if the official tarball uses dynamic linking.
loader="$(readelf -l "$init/bin/rqlited" | sed -n 's/.*Requesting program interpreter: \([^]]*\)].*/\1/p')"
if [[ -n "$loader" ]]; then install -D "$(readlink -f "$loader")" "$init$loader"; fi

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=NetPulse CI CA' \
    -addext 'basicConstraints=critical,CA:TRUE' -keyout "$work/ca.key" -out "$work/ca.pem" >/dev/null 2>&1
install -m 600 "$work/ca.pem" "$init/etc/ca.pem"
echo 'subjectAltName=IP:192.0.2.11,IP:192.0.2.12,IP:192.0.2.13' > "$work/ext"
echo 'extendedKeyUsage=serverAuth,clientAuth' >> "$work/ext"
openssl req -newkey rsa:2048 -nodes -subj '/CN=NetPulse CI VMs' \
    -keyout "$init/etc/db.key" -out "$work/node.csr" >/dev/null 2>&1
openssl x509 -req -in "$work/node.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" \
    -CAcreateserial -days 1 -extfile "$work/ext" -out "$init/etc/db.pem" >/dev/null 2>&1
printf '[{"username":"lab","password":"ci-journal-local-only","perms":["all"]}]\n' > "$init/etc/rqlite-auth.json"

cat > "$init/init" <<'EOF'
#!/bin/busybox sh
set -eu
/bin/busybox --install -s /bin
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs dev /dev
modprobe virtio_pci
modprobe virtio_net
modprobe virtio_blk
modprobe ext4
n=
for parameter in $(cat /proc/cmdline); do
    case "$parameter" in node=*) n="${parameter#node=}";; esac
done
test "$n" -ge 1
test "$n" -le 3
ip link set lo up
ip link set eth0 up
ip addr add "192.0.2.1$n/24" dev eth0
mount -t ext4 /dev/vda /data
exec /bin/rqlited -node-id "vm$n" \
    -http-addr "192.0.2.1$n:4001" -raft-addr "192.0.2.1$n:4002" \
    -http-cert /etc/db.pem -http-key /etc/db.key \
    -node-cert /etc/db.pem -node-key /etc/db.key -node-ca-cert /etc/ca.pem \
    -node-verify-client -auth /etc/rqlite-auth.json -join-as lab \
    -bootstrap-expect 3 -join '192.0.2.11:4002,192.0.2.12:4002,192.0.2.13:4002' /data/rqlite
EOF
chmod 0755 "$init/init"
(cd "$init" && find . -print0 | cpio --null -o --format=newc 2>/dev/null | gzip -1 > "$work/guest.cpio.gz")

ip link add "$bridge" type bridge
touch "$work/owned-bridge"
ip addr add 192.0.2.1/24 dev "$bridge"
ip link set "$bridge" up
nft add table bridge "$rule_table"
touch "$work/owned-rules"
nft add chain bridge "$rule_table" forward '{ type filter hook forward priority -200; policy accept; }'
for n in 1 2 3; do
    tap="np-raft-vm$n"
    ip tuntap add "$tap" mode tap
    touch "$work/owned-tap-$n"
    ip link set "$tap" master "$bridge"
    ip link set "$tap" up
    truncate -s 256M "$work/vm-$n.img"
    mkfs.ext4 -q "$work/vm-$n.img"
done

export NP_VM_KERNEL="$kernel" NP_VM_WORK="$work" NP_VM_RESULTS="$results"
export NP_VM_GATEWAY="$gateway" NP_VM_RULE_TABLE="$rule_table"
rc=0
PYTHONPATH="$root_dir" python3 "$root_dir/tools/cluster_vm_verify.py" || rc=$?
for file in "$results"/*.log "$results"/report.json; do
    if [[ -f "$file" ]]; then
        chmod a+r "$file"
        if [[ "$rc" != 0 && "$file" == *.log ]]; then
            printf '\n--- %s ---\n' "$(basename "$file")"
            tail -n 18 "$file"
        fi
    fi
done
exit "$rc"
