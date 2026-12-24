--[[ Known-state ZFS pools from FreeBSD: makes pools with FreeBSD's own ZFS
and records what FreeBSD says about every file in them. Nothing has to be
installed: FreeBSD has this Lua.

Run as root on a machine for this alone:

    /usr/libexec/flua freebsd_zfs.lua OUT

OUT must not exist. What the pools hold is in LINUX.md. ]]

local ucl, lfs = require("ucl"), require("lfs")
local MB = 1024 * 1024
local OUT = arg[1] or error("give a folder to make")

local function q(s) return "'" .. s:gsub("'", "'\\''") .. "'" end

local function sh(fmt, ...)
    local line = select("#", ...) > 0 and fmt:format(...) or fmt
    local p = io.popen("(" .. line .. ") 2>&1; echo \"=$?\"", "r")
    local text = p:read("a")
    p:close()
    local body, code = text:match("^(.*)=(%d+)\n$")
    if code ~= "0" then error(line .. " failed: " .. body) end
    return body
end

local function lines(s) return s:gmatch("([^\n]+)") end
local function hex(s)
    return (s:gsub(".", function(c) return ("%02x"):format(c:byte()) end))
end
local function whole(path)
    local f = assert(io.open(path, "rb"))
    local s = f:read("a")
    f:close()
    return s
end
local function save(path, data, at)
    local f = assert(io.open(path, at and "r+b" or "wb"))
    if at then f:seek("set", at) end
    f:write(data)
    f:close()
end

local marker = sh("od -An -tx1 -N8 /dev/urandom"):gsub("%s", "")

-- `size` bytes that name the file and the place in it.
local function text(name, size)
    local out, tag = {}, hex(name):sub(1, 24)
    for i = 0, size // 40 do
        out[#out + 1] = ("%s %-24s %010d\n"):format(marker, tag, i)
    end
    return table.concat(out):sub(1, size)
end

local function sha(path)
    return sh("sha256 -q %s", q(path)):sub(1, 64)
end

local function when(s)
    local a, b = s:match("^(%-?%d+)%.(%d+)$")
    return {tonumber(a), tonumber(b)}
end

local KINDS = {["Regular File"] = "file", ["Directory"] = "dir",
    ["Symbolic Link"] = "symlink", ["Fifo File"] = "fifo",
    ["Character Device"] = "chardev", ["Socket"] = "socket"}

local function attributes(path)
    local out = {}
    local any = false
    -- Named as they are kept. Linux keeps the first kind as user.NAME.
    for space, front in pairs({user = "", system = "freebsd:system:"}) do
        for name in sh("lsextattr -qh %s %s", space, q(path)):gmatch(
                "[^\t\n]+") do
            local p = io.popen(("getextattr -qqh %s %s %s | base64 -w 0"
                ):format(space, q(name), q(path)))
            out[front .. name] = p:read("a"):gsub("%s", "")
            p:close()
            any = true
        end
    end
    return any and out or nil
end

local function record(root, rel, dataset)
    local path = root .. rel
    local kind, inode, size, uid, gid, mode, links, a, m, c, b, flags = sh(
        "stat -f '%%HT|%%i|%%z|%%u|%%g|%%p|%%l|%%Fa|%%Fm|%%Fc|%%FB|%%f' %s",
        q(path)):match("^" .. ("([^|]*)|"):rep(11) .. "([^|\n]*)\n$")
    local t = {path = rel, path_hex = hex(rel), type = KINDS[kind] or kind,
        inode = tonumber(inode), size = tonumber(size), uid = tonumber(uid),
        gid = tonumber(gid), mode = tonumber(mode, 8),
        links = tonumber(links), accessed = when(a), modified = when(m),
        changed = when(c), created = when(b), flags = tonumber(flags),
        dataset = dataset}
    if t.type == "symlink" then
        t.target_hex = hex((sh("readlink -n %s", q(path))))
    elseif t.type == "file" then
        t.sha256 = sha(path)
    end
    if t.type == "file" or t.type == "dir" then
        t.xattrs = attributes(path)
    end
    if t.type == "file" and rel:find("acl") then
        t.acl = sh("getfacl -nq %s", q(path))
    end
    return t
end

-- Every file of the pool, snapshots too.
local function record_all(root, snaps)
    local where, out, tops = {}, {}, {root}
    local function see()
        for line in lines(sh("mount -p")) do
            local dev, at, kind = line:match("^(%S+)%s+(%S+)%s+(%S+)")
            if kind == "zfs" then where[at] = dev end
        end
    end
    for _, s in ipairs(snaps or {}) do
        sh("ls %s", q(root .. s))           -- mounted when it is used
        tops[#tops + 1] = root .. s
    end
    see()
    for _, top in ipairs(tops) do
        for path in lines(sh("find %s -mindepth 1 | sort", q(top))) do
            local at = path
            while not where[at] do at = at:match("^(.*)/[^/]*$") end
            out[#out + 1] = record(root, path:sub(#root + 1), where[at])
        end
    end
    return out
end

local function images(pool, count, mb)
    local folder, names = OUT .. "/." .. pool, {}
    sh("mkdir -p %s", q(folder))
    for i = 1, count do
        names[i] = ("%s/%s-%d.img"):format(folder, pool, i - 1)
        sh("truncate -s %dm %s", mb, q(names[i]))
    end
    return folder, names
end

local function create(pool, opts, layout)
    sh("zpool create -f -o cachefile=none -R /mnt/%s -O mountpoint=/ %s %s %s",
        pool, opts, pool, layout)
end

local function import(pool, folder, opts)
    sh("zpool import -d %s -o cachefile=none -R /mnt/%s %s %s", q(folder),
        pool, opts or "", pool)
end

-- A few files of each kind.
local function some(root, folder)
    local p = root .. "/" .. folder .. "/"
    for _, n in ipairs({0, 1, 60, 111, 112, 113, 511, 512, 513, 4096, 5000,
            131072, 131073, 700001}) do
        save(p .. "text-" .. n .. ".txt", text(folder .. n, n))
    end
    sh("dd if=/dev/urandom of=%srandom.bin bs=300000 count=1", p)
    save(p .. "zeros.bin", ("\0"):rep(300000))
    sh("truncate -s 2000000 %sholes.bin", p)
    save(p .. "holes.bin", text("holes", 5000), 0)
    save(p .. "holes.bin", text("holes2", 5000), 900000)
    sh("mkdir %sfolder", p)
    save(p .. "folder/inside.txt", text(folder .. "inside", 1234))
    sh("ln -s folder/inside.txt %slink", p)
    sh("ln %stext-60.txt %sfolder/second-name", p, p)
    sh("mkfifo %spipe", p)
    save(p .. "Größe – ñ 名前.txt", text(folder .. "name", 77))
    sh("setextattr user known %s %stext-60.txt", marker, p)
    sh("setextattr user long %s %stext-111.txt", ("v"):rep(3000), p)
    sh("setextattr system known 'only root sees this' %stext-60.txt", p)
    save(p .. "acl.txt", text(folder .. "acl", 300))
    sh("setfacl -m user:1001:rwx::allow,group:80:r::deny %sacl.txt", p)
    sh("chown 1001:80 %stext-512.txt; chmod 4710 %stext-512.txt", p, p)
    save(p .. "flags.txt", text(folder .. "flags", 90))
    sh("chflags nodump,uarch,hidden %sflags.txt", p)
    sh("touch -t 199902031405.06 %stext-1.txt", p)
end

local function removed(root, pool, folder, gone)
    local p = root .. "/" .. folder
    save(p .. "/removed.txt", text("removed", 50))
    save(p .. "/removed.bin", text("removed.bin", 400000))
    sh("mkdir %s/removed-folder", p)
    save(p .. "/removed-folder/inside.txt", text("inside", 3000))
    sh("zpool sync %s", pool)
    local found = {}
    for _, n in ipairs({"/removed.txt", "/removed.bin", "/removed-folder",
            "/removed-folder/inside.txt"}) do
        found[#found + 1] = record(root, "/" .. folder .. n)
    end
    local start = tonumber((sh("date +%s"))) * 1000000000
    sh("rm -r %s/removed*", p)
    sh("zpool sync %s", pool)
    for _, t in ipairs(found) do
        t.deleted_between = {start,
            (tonumber((sh("date +%s"))) + 1) * 1000000000}
        t.states_later = 0
        gone[#gone + 1] = t
    end
end

-- Where zdb says the content of each file is.
local function places(folder, dataset)
    local out, now, wait, here = {}, nil, false, false
    local p = io.popen(("zdb -e -p %s -ddddd %s 2>/dev/null"):format(
        q(folder), dataset))
    for line in p:lines() do
        if line:find("^Dataset ") then
            here, now = line:match("^Dataset (.-) %[") == dataset, nil
        elseif not here then
        elseif line:find("^%s*Object  lvl") then
            wait = true
        elseif wait then
            now, wait = {}, false
            out[tonumber(line:match("%d+"))] = now
        elseif now then
            local at, rest = line:match("^%s*(%x+)%s+L0 (.*)$")
            local n, place, size = (rest or ""):match("^(%d+):(%x+):(%x+) ")
            if rest and rest:find("^EMBEDDED") then
                now[#now + 1] = {tonumber(at, 16), 0, 0, true}
            elseif n and size ~= "0" then
                now[#now + 1] = {tonumber(at, 16), tonumber(n),
                    tonumber(place, 16), false}
            end
        end
    end
    p:close()
    return out
end

-- The device of a volume takes a moment to appear.
local function volume(name)
    local at = "/dev/zvol/" .. name
    sh("for i in 1 2 3 4 5 6 7 8 9; do [ -e %s ] && exit; sleep 1; done; "
        .. "false", at)
    return at
end

local function datasets(pool)
    local out, volumes = {}, {}
    for line in lines(sh("zfs list -Hp -t all -r -o name,type,creation,"
            .. "referenced,mountpoint,guid %s", pool)) do
        local n, kind, c, r, m, g = line:match("^" .. ("([^\t]*)\t"):rep(5)
            .. "(.*)$")
        out[#out + 1] = {name = n, type = kind, creation = c,
            referenced = r, mountpoint = m, guid = g}
        if kind == "volume" then volumes[n] = sha(volume(n)) end
    end
    return out, volumes
end

local function sums(names)
    local base, all = {}, {}
    for i, n in ipairs(names) do
        base[i], all[i] = n:match("[^/]*$"), sha(n)
        sh("mv %s %s/", q(n), q(OUT))
    end
    return base, all
end

-- Records an exported pool as FreeBSD shows it.
local function finish(pool, folder, names, t, snaps)
    local root = "/mnt/" .. pool
    import(pool, folder, "-o readonly=on")
    t.name, t.files, t.root = pool, record_all(root, snaps), {}
    t.datasets, t.volumes = datasets(pool)
    if not next(t.volumes) then t.volumes = nil end
    t.status = {guid = sh("zpool get -Hpo value guid %s", pool):match("%d+")}
    sh("zpool export %s", pool)
    local walked = sh("zdb -e -p %s -b %s || true", q(folder), pool)
    t.status.allocated = tonumber(walked:match("!= alloc (%d+)") or
        walked:match("bp allocated:%s*(%d+)")) - tonumber(
        walked:match("bp cloned:%s*(%d+)") or 0)    -- counted twice
    local at = {}
    for _, f in ipairs(t.files) do
        if f.type == "file" then
            at[f.dataset] = at[f.dataset] or places(folder, f.dataset)
            f.places = at[f.dataset][f.inode]
        end
    end
    t.images, t.sha256 = sums(names)
    print(pool, #t.files .. " files")
    return t
end

-- What FreeBSD makes when it is told nothing.
local function plain()
    local pool, root = "bsd-plain", "/mnt/bsd-plain"
    local folder, names = images(pool, 1, 200)
    create(pool, "", q(names[1]))
    local gone = {}
    for n, opts in pairs({data = "", packed = "-o compression=zstd "
            .. "-o recordsize=1M -o checksum=blake3", folders =
            "-o xattr=dir -o compression=off", old = "-o version=4 "
            .. "-o normalization=formD -o casesensitivity=insensitive",
            twice = "-o copies=2 -o dnodesize=auto -o checksum=skein"}) do
        sh("zfs create %s %s/%s", opts, pool, n)
        some(root, n)
        removed(root, pool, n, gone)
    end
    sh("zfs create -V 8m %s/disk", pool)
    save("/tmp/volume", text("disk", 3 * MB))
    sh("dd if=/tmp/volume of=%s bs=1m", volume(pool .. "/disk"))
    sh("zfs snapshot %s/data@before", pool)
    save(root .. "/data/text-5000.txt", text("changed", 6000))
    sh("cp %s/data/random.bin %s/data/cloned.bin", root, root)
    sh("zpool export %s", pool)
    return finish(pool, folder, names, {ashift = 9, deleted = gone},
        {"/data/.zfs/snapshot/before"})
end

-- As an installer and a file server lay out a disk: swap space, and then the
-- pool in a partition.
local function parted()
    local pool, root = "bsd-parted", "/mnt/bsd-parted"
    local folder, names = images(pool, 1, 200)
    local md = sh("mdconfig -a -t vnode -f %s", q(names[1])):match("%S+")
    sh("gpart create -s gpt %s && gpart add -t freebsd-swap -s 16m %s && "
        .. "gpart add -t freebsd-zfs -a 1m %s", md, md, md)
    local first = sh("gpart show %s", md):match("(%d+)%s+%d+%s+2%s")
    create(pool, "-O atime=off -O compression=lz4 -o ashift=12",
        "/dev/" .. md .. "p2")
    sh("zfs create %s/share", pool)
    some(root, "share")
    sh("zpool export %s", pool)
    local t = {ashift = 12, partition = tonumber(first) * 512}
    local real = names
    names = {}
    t = finish(pool, "/dev", names, t)
    sh("mdconfig -d -u %s", md)
    t.images, t.sha256 = sums(real)
    return t
end

-- RAID-Z as a file server makes it, with a mirror for the log.
local function raidz()
    local pool, root = "bsd-z2", "/mnt/bsd-z2"
    local folder, names = images(pool, 5, 90)
    create(pool, "-O compression=lz4 -O atime=off -o ashift=12",
        "raidz2 " .. table.concat(names, " "))
    for _, n in ipairs({"share", "jails"}) do
        sh("zfs create %s/%s", pool, n)
        some(root, n)
    end
    sh("zpool export %s", pool)
    return finish(pool, folder, names, {ashift = 12, disks = true,
        lacks = {{0}, {1, 4}}, refused_without = {{0, 2, 3}}})
end

-- The last changes are only in the log.
local function logged()
    local pool, root = "bsd-log", "/mnt/bsd-log"
    local folder, names = images(pool, 1, 200)
    create(pool, "-O atime=off -o ashift=12", q(names[1]))
    local gone = {}
    for n, opts in pairs({data = "", folders = "-o xattr=dir"}) do
        sh("zfs create %s %s/%s", opts, pool, n)
        some(root, n)
        save(root .. "/" .. n .. "/removed.bin", text("removed", 70000))
        save(root .. "/" .. n .. "/again.txt", text("again", 1000))
        sh("fsync %s/%s/again.txt", root, n)        -- so that it has a log
    end
    sh("zpool sync %s && zpool freeze %s", pool, pool)
    for _, n in ipairs({"data", "folders"}) do
        local p = root .. "/" .. n .. "/"
        gone[#gone + 1] = record(root, "/" .. n .. "/removed.bin")
        save(p .. "new.txt", text("new", 100))
        save(p .. "large.bin", text("large", 400000))
        save(p .. "again.txt", text("more", 1500), 500)
        save(p .. "text-131073.txt", text("inside", 300), 131000)
        sh("truncate -s 7 %stext-512.txt; truncate -s 9000 %stext-513.txt",
            p, p)
        sh("chmod 600 %stext-111.txt; chown 1001:80 %stext-112.txt", p, p)
        sh("touch -t 200102030405.06 %stext-113.txt", p)
        sh("chflags nodump %stext-4096.txt", p)
        sh("setfacl -m user:1002:r::allow %stext-5000.txt", p)
        sh("setextattr user late %s %stext-0.txt", marker, p)
        sh("rmextattr user long %stext-111.txt", p)
        sh("mkdir %slate; ln -s ../new.txt %slate/link", p, p)
        sh("mv %szeros.bin %slate/renamed.bin; ln %snew.txt %slate/hard",
            p, p, p, p)
        sh("rm %sremoved.bin", p)
        sh("fsync %snew.txt %slarge.bin", p, p)
    end
    sh("sync")
    local live = record_all(root)
    sh("cp %s %s.copy", names[1], names[1])
    sh("zpool export -f %s || true", pool)
    sh("mv %s.copy %s && cp %s %s/kept", names[1], names[1], names[1], OUT)
    import(pool, folder, "-f")
    local files = record_all(root)
    sh("zpool export %s", pool)
    sh("mv %s/kept %s", OUT, names[1])
    local log = sh("zdb -e -p %s -iiii %s || true", q(folder), pool)
    local base, all = sums(names)
    print(pool, #live .. " files")
    return {name = pool, images = base, sha256 = all, live = live,
        files = files, logged = true, ashift = 12, deleted_in_log = gone,
        log = log}
end

assert(not lfs.attributes(OUT), OUT .. " exists")
sh("mkdir -p %s", q(OUT))
sh("sysctl vfs.zfs.txg.timeout=600")
local truth = {marker = marker, started = sh("date -u +%Y-%m-%dT%H:%M:%SZ"
    ):sub(1, -2), os = sh("uname -sr"):sub(1, -2), system = "FreeBSD",
    kernel = sh("uname -v"):sub(1, -2),
    zfs = sh("zfs version"):match("%S+"), pools = {}}
for _, make in ipairs({plain, parted, raidz, logged}) do
    truth.pools[#truth.pools + 1] = make()
    save(OUT .. "/ground-truth.json", ucl.to_json(truth))
end
sh("sysctl vfs.zfs.txg.timeout=5; rmdir %s/.bsd-*", q(OUT))
