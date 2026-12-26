#!/bin/sh
# Run by NetBSD in QEMU (tests/crosscheck_wapbl.py). ld0 is a tar that takes
# the script in and the answers out; the volumes are on ld1 and up.
#
#   run.sh make DIR   makes the volumes, puts files on them, changes them once
#                     more, and leaves them mounted for the plug to be pulled
#   run.sh say DIR    mounts them as they were then left, and writes down what
#                     NetBSD says of every file
OUT=$2
DEV=/mnt/dev
VOLUMES="1:old 2:new 3:attributes 4:end 5:closed"
mkdir -p "$OUT" /mnt/v

noise() {
    openssl enc -aes-128-ctr -nosalt -K "$(printf %032d "$1")" \
        -iv 00000000000000000000000000000000 </dev/zero 2>/dev/null |
        head -c "$2"
}

files() {
    cd "$1" || exit 1
    n=0
    for size in 0 1 511 512 1023 1024 1025 4096 8191 8192 8193 32768 32769 \
            65536 98304 98305 131073 400000 3000000; do
        n=$((n + 1)); noise $n $size > "size$size"
    done
    noise 50 12000000 > large
    noise 51 5000 | dd of=holes bs=1 seek=20000000 conv=notrunc 2>/dev/null
    noise 52 70000 | dd of="mostly a hole" bs=65536 seek=40000 conv=notrunc \
        2>/dev/null
    mkdir -p many deep/a/b/c/d/e/f
    for i in $(jot 700); do echo "$i" > "many/a file with number $i"; done
    noise 54 1000 > deep/a/b/c/d/e/f/bottom
    ln -s size1 short
    ln -s "$(jot -s / -b 0123456789 19)" long19
    ln -s "$(jot -s / -b 0123456789 60)" long60
    ln size1024 "a second name"
    mkfifo pipe
    printf b > "$(jot -s '' -b n 255)"
    noise 55 3000 > owned; chown 1234:4321 owned; chmod 4751 owned
    noise 56 3000 > flags; chflags nodump,uappnd,opaque flags
    chmod 1777 many
    touch -t 200102030405.06 size511
    if [ "$2" = attributes ]; then
        setextattr user note "a value" size1023
        setextattr user long "$(noise 57 900 | openssl base64 -A)" size1023
        setextattr user "of a folder" "another value" deep
        setextattr system hidden "seen by root" size1023
    fi
    cd /
}

# The changes that are to be in the journal alone.
last() {
    cd "$1" || exit 1
    mkdir last last/inner
    for i in $(jot 60); do echo "late $i" > "last/file $i"; done
    noise 60 40000 > last/inner/larger
    for i in $(jot 30 100); do rm "many/a file with number $i"; done
    mv size4096 last/moved
    mv deep/a/b deep/elsewhere
    rm size98305
    noise 61 9000 >> size1025
    chmod 600 size8192
    ln size8193 last/linked
    ln -s nowhere last/link
    cd /
}

busy() {
    i=0
    while :; do
        i=$((i + 1))
        mkdir "$1/last/round $i"
        # Folders are spread over the volume, so many places change.
        for k in 1 2 3 4 5 6 7 8 9 10 11 12; do
            mkdir "$1/last/round $i/$k"
            echo "$i $k" > "$1/last/round $i/$k/file"
        done
        mv "$1/many/a file with number $((i + 100))" "$1/last/round $i/moved"
        rm -r "$1/last/round $((i - 1))/3"
        echo "$i" >> "$1/size100"
        sqlite3 "$1/last/database" \
            "create table if not exists t (a); insert into t values ($i);"
    done >/dev/null 2>&1
}

stats() {
    cd "$1" || exit 1
    find -x . ! -type s | sort | while read -r f; do
        stat -f '%i|%Sp|%l|%u|%g|%z|%Fm|%FB|%f|%N' "$f"
    done > "$OUT/$2.stat"
    cd /
}

say() {
    stats "$1" "$2"
    cd "$1" || exit 1
    find -x . -type f -print0 | xargs -0 sha256 -n |
        sed 's/  */ /' > "$OUT/$2.sha256"
    find -x . -type l | sort | while read -r f; do
        printf '%s|' "$f"; readlink "$f"
    done > "$OUT/$2.links"
    for space in user system; do
        for f in size1023 size1024 deep; do
            for a in $(lsextattr -q $space $f 2>/dev/null | tr ' \t' '?\n')
            do
                printf '%s|%s.%s|' "$f" $space "$a"
                getextattr -q $space "$(echo "$a" | tr '?' ' ')" $f |
                    od -An -v -tx1 | tr -d ' \n' | sed 's/0a$//'
                echo
            done
        done
    done > "$OUT/$2.attrs"
    cd /
}

set -x
if [ "$1" = make ]; then
    newfs -I -O 1 -b 8192 -f 1024 $DEV/rld1d >/dev/null || exit 1
    newfs -I -O 2 -b 16384 -f 2048 $DEV/rld2d >/dev/null || exit 1
    newfs -I -O 2ea -b 32768 -f 4096 $DEV/rld3d >/dev/null || exit 1
    # The journal goes after the volume where there is room.
    newfs -I -O 2 -b 16384 -f 2048 -s 409600 $DEV/rld4d >/dev/null || exit 1
    newfs -I -O 2 -b 8192 -f 1024 $DEV/rld5d >/dev/null || exit 1
    for v in $VOLUMES; do
        n=${v%%:*} name=${v#*:}
        mkdir -p "/mnt/v/$name"
        mount -t ffs -o log "$DEV/ld${n}d" "/mnt/v/$name" || exit 1
        files "/mnt/v/$name" "$name"
    done
    sync; sleep 3; sync
    last /mnt/v/closed
    umount /mnt/v/closed
    # Long enough for what came before to be written to its places.
    sleep 45
    set +x
    for name in old new attributes end; do last "/mnt/v/$name"; done
    # What changed is now in memory alone. Having one file written makes NetBSD
    # write the journal, and right after it the places. The disks are made slow
    # first, and changes go on until the plug is pulled, so that at any moment
    # some are in the journal and not yet in their places.
    echo "slow-the-disks" | tr - _
    read -r answer
    for name in old new attributes end; do
        busy "/mnt/v/$name" &
    done
    sleep 40
else
    for v in $VOLUMES; do
        n=${v%%:*} name=${v#*:}
        mkdir -p "/mnt/v/$name"
        # Read-only, NetBSD keeps the journal in memory; what it says then is
        # written down too. Mounted for writing it puts it in its places.
        mount -t ffs -r "$DEV/ld${n}d" "/mnt/v/$name" || exit 1
        stats "/mnt/v/$name" "$name.readonly"
        umount "/mnt/v/$name" || exit 1
        mount -t ffs "$DEV/ld${n}d" "/mnt/v/$name" || exit 1
        say "/mnt/v/$name" "$name"
    done
    uname -a > "$OUT/uname"
    tar -C "$(dirname "$OUT")" -b 64 -cf $DEV/rld0d "$(basename "$OUT")"
fi
