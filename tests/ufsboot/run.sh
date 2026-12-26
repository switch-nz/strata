#!/bin/sh
# Run by FreeBSD in QEMU (tests/crosscheck_ufs.py): makes UFS volumes on the
# empty disks vtbd2 to vtbd6, puts files on them, and writes down what FreeBSD
# itself then says of every file. $1 is the folder to leave that in.
OUT=$1
mkdir -p "$OUT" /v
set -x

# noise SEED BYTES: content that is the same every time it is made
noise() {
    openssl enc -aes-128-ctr -nosalt -K "$(printf %032d "$1")" \
        -iv 00000000000000000000000000000000 </dev/zero 2>/dev/null |
        head -c "$2"
}

# files DIR: what there is on every volume
files() {
    cd "$1" || exit 1
    n=0
    for size in 0 1 511 512 1023 1024 1025 4096 8191 8192 8193 32768 32769 \
            65536 98304 98305 131073 400000 3000000; do
        n=$((n + 1)); noise $n $size > "size$size"
    done
    noise 50 12000000 > large
    truncate -s 30000000 holes
    noise 51 5000 | dd of=holes bs=1 oseek=20000000 conv=notrunc 2>/dev/null
    truncate -s 3000000000 "mostly a hole"
    noise 52 70000 | dd of="mostly a hole" bs=65536 oseek=40000 conv=notrunc \
        2>/dev/null
    noise 53 70001 >> "mostly a hole"
    mkdir -p many deep/a/b/c/d/e/f
    for i in $(jot 700); do echo "$i" > "many/a file with number $i"; done
    noise 54 1000 > deep/a/b/c/d/e/f/bottom
    ln -s size1 short
    ln -s "$(jot -s / -b 0123456789 19)" long19
    ln -s "$(jot -s / -b 0123456789 12)" long12
    ln -s "$(jot -s / -b 0123456789 60)" long60
    ln size1024 "a second name"
    mkfifo pipe
    printf a > "$(printf '\303\251\346\227\245\346\234\254')"
    printf b > "$(jot -s '' -b n 255)"
    noise 55 3000 > owned; chown 1234:4321 owned; chmod 4751 owned
    noise 56 3000 > flags; chflags nodump,uappnd,uarch flags
    chmod 1777 many
    touch -d 2001-02-03T04:05:06.789 size511
    touch -d 1960-01-01T00:00:00 size512
    setextattr user note "a value" size1023
    noise 57 900 | openssl base64 -A > /tmp/value
    setextattr -i user long size1023 < /tmp/value
    setextattr user "of a folder" "another value" deep
    setextattr system hidden "seen by root" size1023
    setfacl -m u:77:rx,g:88:r size1024
    cd /
}

# remove DIR: deletes some of them, and names what it deleted
remove() {
    cd "$1" || exit 1
    mkdir gone_folder
    for i in $(jot 9); do echo "$i" > "gone_folder/inside $i"; done
    for i in $(jot 20); do noise "$i" $((i * 3000)) > "gone$i"; done
    sync
    {
        for i in $(jot 20); do echo "gone$i"; done
        for i in $(jot 40 100 490 10); do
            echo "many/a file with number $i"
        done
        echo "size98305"
    } > "$2"
    while read -r f; do rm "$f"; done < "$2"
    rm -r gone_folder
    echo gone_folder >> "$2"
    cd /
}

# say DIR NAME: what FreeBSD says of everything in DIR
say() {
    sync
    cd "$1" || exit 1
    find -x . ! -type s | sort | while read -r f; do
        stat -f '%i|%Sp|%l|%u|%g|%z|%Fm|%FB|%f|%N' "$f"
    done > "$OUT/$2.stat"
    find -x . -type f ! -path './.snap/*' -print0 | sort -z |
        xargs -0 sha256 -r > "$OUT/$2.sha256"
    find -x . -type l | sort | while read -r f; do
        printf '%s|' "$f"; readlink "$f"
    done > "$OUT/$2.links"
    for space in user system; do
        for f in size1023 size1024 deep; do
            for a in $(lsextattr -q $space $f | tr ' ' '?'); do
                printf '%s|%s.%s|' "$f" $space "$a"
                getextattr -qx $space "$(echo "$a" | tr '?' ' ')" $f |
                    tr -d ' \n'
                echo
            done
        done
    done > "$OUT/$2.attrs"
    cd /
}

# volume NAME DEVICE MOUNT-OPTIONS NEWFS-OPTIONS..
volume() {
    name=$1 dev=$2 opts=$3; shift 3
    newfs "$@" "$dev" > /dev/null || exit 1
    mkdir -p "/v/$name"
    mount -o "$opts" "$dev" "/v/$name" || exit 1
    files "/v/$name"
    remove "/v/$name" "$OUT/$name.gone"
}

# A volume on a whole disk, unmounted.
volume plain /dev/vtbd2 acls -O2 -U -L plain
say /v/plain plain
umount /v/plain

# An MBR with a FreeBSD slice, and the BSD partition table in that.
gpart create -s mbr vtbd3
gpart add -t freebsd vtbd3
gpart create -s bsd vtbd3s1
gpart add -t freebsd-ufs -s 180m vtbd3s1
gpart add -t freebsd-swap -s 8m vtbd3s1
gpart add -t freebsd-ufs vtbd3s1
volume old /dev/vtbd3s1a rw -O1 -b 8192 -f 1024
say /v/old old
umount /v/old
# Soft updates with their journal; still mounted when the power goes.
volume journaled /dev/vtbd3s1d acls -O2 -j -b 16384 -f 2048
say /v/journaled journaled

# GPT, and the largest blocks. Still mounted.
gpart create -s gpt vtbd4
gpart add -t freebsd-ufs -l big vtbd4
volume big /dev/vtbd4p1 acls,sync -O2 -b 65536 -f 8192 -L big
say /v/big big

# Snapshots: the volume at two earlier times, and as it was left.
volume snapshots /dev/vtbd5 rw -O2 -U -b 32768 -f 4096
say /v/snapshots first
mksnap_ffs /v/snapshots /v/snapshots/.snap/first
rm -r /v/snapshots/many
noise 90 5000000 > /v/snapshots/large
noise 91 500000 > /v/snapshots/new1
say /v/snapshots second
mksnap_ffs /v/snapshots /v/snapshots/.snap/second
rm /v/snapshots/size* /v/snapshots/new1
noise 92 2500000 > /v/snapshots/new2
mkdir /v/snapshots/newer
say /v/snapshots snapshots
sync
for s in first second; do
    sha256 -r /v/snapshots/.snap/$s
    u=$(mdconfig -a -t vnode -o readonly -f /v/snapshots/.snap/$s)
    mkdir -p /v/$s
    mount -r "/dev/$u" /v/$s && ls /v/$s | wc -l
    umount /v/$s
    mdconfig -d -u "$u"
done > "$OUT/snapshots.whole"
# As it is once nothing is written any more, and a copy of one.
umount /v/snapshots
mount -r /dev/vtbd5 /v/snapshots
for s in first second; do
    sha256 -r /v/snapshots/.snap/$s
done > "$OUT/snapshots.after"
dd if=/v/snapshots/.snap/first of=/dev/vtbd6 bs=1m
umount /v/snapshots
uname -a > "$OUT/uname"
