#!/usr/bin/env python3
"""Stage kernel_kc.gpuaddon on the phone from Termux, like `oneios-tool phone addon FILE --cdhashes LIST`.

Run in Termux (needs root: `su`), with the add-on and its .cdhashes list in the same folder:

    pkg install python
    python install_gpuaddon.py                      # installs ./kernel_kc.gpuaddon
    python install_gpuaddon.py --dry-run            # shows what it would do, changes nothing
    python install_gpuaddon.py --rollback DIR       # puts back a backup this script made

What it does (the same steps as oneios-tool's `phone addon`):
  1. refuses while an OneiOS session is open
  2. backs up the files it will touch to ~/oneios-addon-backup-<time>/
  3. stages the add-on as image/kernel.kc.gpuaddon
  4. adds the add-on's CDHashes to image/overlay/userland/owner-trust.json
  5. updates that file's entry in image/manifest.json
  6. rewrites the lines of image.sha256 and image.ids for every file it replaced
  7. checks that manifest.json and image.sha256 agree
"""
import hashlib, json, os, subprocess, sys, time, shutil

STAGE = os.environ.get("ONEIOS_STAGE", "/data/local/tmp/oneios")
TMP = STAGE + "-addon-tmp"
TRUST = "overlay/userland/owner-trust.json"
ADDON_PATH = "kernel.kc.gpuaddon"
FAKE_ROOT = os.environ.get("ONEIOS_FAKE_ROOT") == "1"  # testing only: no su


def die(msg):
    print("install_gpuaddon: " + msg, file=sys.stderr)
    sys.exit(1)


def root(cmd, data=None, check=True):
    argv = ["sh", "-c", cmd] if FAKE_ROOT else ["su", "-c", cmd]
    try:
        r = subprocess.run(argv, input=data, capture_output=True)
    except FileNotFoundError:
        die("no `su` found: this needs root (KernelSU/Magisk) granted to Termux")
    if check and r.returncode != 0:
        die("root command failed: %s\n%s" % (cmd, r.stderr.decode(errors="replace")))
    return r.stdout


def root_text(cmd):
    return root(cmd).decode()


def read_staged(rel):
    return root("cat %s/%s" % (STAGE, rel))


def session_open():
    out = root_text(
        "p=$(cat %s/session/xnuhost.pid 2>/dev/null); [ -n \"$p\" ] && "
        "cat /proc/$p/cmdline 2>/dev/null | tr '\\0' ' ' | grep -q xnuhost && echo open || echo closed" % STAGE
    ).strip()
    return out == "open"


def cdhash_list(text):
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        w = line.split()[0].lower()
        if len(w) != 40 or any(c not in "0123456789abcdef" for c in w):
            die("not a CDHash line: %r" % line)
        out.append(w)
    return out


def dumps(obj):
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


def sums_map(text):
    m = {}
    for line in text.splitlines():
        if "  " in line:
            sha, path = line.split("  ", 1)
            path = path.strip()
            m[path[2:] if path.startswith("./") else path] = sha.strip()
    return m


def replace_line(text, path, newline, add_if_missing):
    """Replace the line whose last field is `path`; keep every other line as it is."""
    lines = text.splitlines()
    for i, l in enumerate(lines):
        f = l.split()
        if len(f) >= 2 and f[-1] == path:
            lines[i] = newline
            break
    else:
        if not add_if_missing:
            die("a list has no line for %s" % path)
        lines.append(newline)
    return "\n".join(lines) + "\n"


def drop_line(text, path):
    return "".join(l + "\n" for l in text.splitlines() if not (l.split() and l.split()[-1] == path))


def write_root(path, data, mode="0644"):
    """Write `data` to STAGE/path atomically (via .part), root-owned. Returns (sha256, ids line value)."""
    dest = "%s/%s" % (STAGE, path)
    root("mkdir -p \"$(dirname '%s')\"" % dest)
    root("cat > '%s.part' && { chown root:root '%s.part' 2>/dev/null || true; } && chmod %s '%s.part' && mv -f '%s.part' '%s'"
         % (dest, dest, mode, dest, dest, dest), data=data)
    return hashlib.sha256(data).hexdigest()


def ids_of(path):
    return root_text("stat -c '%%d:%%i:%%s:%%Y' '%s/%s'" % (STAGE, path)).strip()


def main():
    args = sys.argv[1:]
    here = os.path.dirname(os.path.abspath(__file__))
    if args[:1] == ["--rollback"]:
        if len(args) != 2:
            die("usage: --rollback BACKUP_DIR")
        return rollback(args[1])
    dry = "--dry-run" in args
    args = [a for a in args if a != "--dry-run"]
    addon_file = args[0] if args else os.path.join(here, "kernel_kc.gpuaddon")
    list_file = args[1] if len(args) > 1 else addon_file + ".cdhashes"
    if not os.path.isfile(addon_file):
        die("%s not found (put it next to this script)" % addon_file)
    blob = open(addon_file, "rb").read()
    if blob[:8] != b"NGPUADD2":
        die("%s is not a boot addon (NGPUADD2)" % addon_file)
    if len(blob) > 64 << 20:
        die("addon is over xnuhost's 64 MiB limit")
    if not os.path.isfile(list_file):
        die("%s not found (the add-on's CDHashes)" % list_file)
    add = cdhash_list(open(list_file).read())
    if not add:
        die("%s lists no CDHashes" % list_file)

    if session_open():
        die("a OneiOS session is open: return to One UI first")

    manifest = json.loads(read_staged("image/manifest.json").decode())
    sha_text = read_staged("image.sha256").decode()
    ids_text = read_staged("image.ids").decode()
    entries = {f["path"]: f for f in manifest.get("files", []) if "path" in f}
    if TRUST not in entries:
        die("the phone's image set lists no %s: the add-on's code would not be trusted" % TRUST)
    trust_old = read_staged("image/" + TRUST).decode()
    trust = json.loads(trust_old)
    if not isinstance(trust.get("cdhashes"), list):
        die("owner-trust.json has no \"cdhashes\" list")
    before = [h.lower() for h in trust["cdhashes"]]
    allh = sorted(set(before) | set(add))
    new = len(set(allh) - set(before))
    trust["cdhashes"] = allh
    trust_new = dumps(trust).encode()
    print("add-on: %s (%d bytes), %d CDHashes (%d new in owner-trust.json)" % (addon_file, len(blob), len(add), new))

    # check the set is consistent before we touch it (what xnuhost's preflight checks)
    cur = sums_map(sha_text)
    for p, f in entries.items():
        if p in ("xnuhost.conf", "overlay/userland/xnuhost.conf") or p == TRUST:
            continue
        if cur.get(p) != f.get("sha256"):
            die("the phone's image set is not consistent before the change (%s): not touching it" % p)

    entries[TRUST]["sha256"] = hashlib.sha256(trust_new).hexdigest()
    entries[TRUST]["size"] = len(trust_new)
    manifest_new = dumps(manifest).encode()

    if dry:
        print("dry run: would stage image/%s, image/%s, image/manifest.json and rewrite image.sha256/image.ids" % (ADDON_PATH, TRUST))
        return

    # backup
    bdir = os.path.expanduser("~/oneios-addon-backup-" + time.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(bdir)
    for rel in ("image/manifest.json", "image/" + TRUST, "image.sha256", "image.ids"):
        open(os.path.join(bdir, rel.replace("/", "__")), "wb").write(read_staged(rel))
    had_addon = root_text("[ -f %s/image/%s ] && echo yes || echo no" % (STAGE, ADDON_PATH)).strip() == "yes"
    if had_addon:
        open(os.path.join(bdir, "image__" + ADDON_PATH), "wb").write(read_staged("image/" + ADDON_PATH))
    open(os.path.join(bdir, "had_addon"), "w").write("1" if had_addon else "0")
    print("backup: %s" % bdir)

    # stage: addon, owner-trust.json, manifest.json
    staged = [(ADDON_PATH, blob), (TRUST, trust_new), ("manifest.json", manifest_new)]
    for path, data in staged:
        sha = write_root("image/" + path, data)
        ids = ids_of("image/" + path)
        sha_text = replace_line(sha_text, path, "%s  %s" % (sha, path), path == ADDON_PATH)
        ids_text = replace_line(ids_text, path, "%s %s" % (ids, path), path == ADDON_PATH)
        print("staged %s  image/%s" % (sha, path))
    write_root("image.sha256", sha_text.encode(), "0600")
    write_root("image.ids", ids_text.encode(), "0600")
    root("sync")

    # check: manifest.json and image.sha256 agree, and the add-on is what we sent
    m2 = json.loads(read_staged("image/manifest.json").decode())
    s2 = sums_map(read_staged("image.sha256").decode())
    bad = []
    n = 0
    for f in m2["files"]:
        p = f["path"]
        if p in ("xnuhost.conf", "overlay/userland/xnuhost.conf"):
            continue
        n += 1
        if s2.get(p) != f["sha256"]:
            bad.append(p)
    if s2.get(ADDON_PATH) != hashlib.sha256(blob).hexdigest():
        bad.append(ADDON_PATH)
    if bad:
        print("PROBLEM: these disagree: %s\nRolling back." % ", ".join(bad), file=sys.stderr)
        rollback(bdir)
        sys.exit(1)
    print("image: manifest.json and the %d files it lists agree" % n)
    print("done. Boot OneiOS, then send the bug report. To undo: python %s --rollback %s" % (os.path.basename(sys.argv[0]), bdir))


def rollback(bdir):
    if not os.path.isdir(bdir):
        die("no backup folder %s" % bdir)
    if session_open():
        die("a OneiOS session is open: return to One UI first")

    def b(name):
        return open(os.path.join(bdir, name), "rb").read()

    sha_text = b("image.sha256").decode()
    ids_text = b("image.ids").decode()
    had = b("had_addon").decode() == "1"
    restore = [("manifest.json", "image__manifest.json"), (TRUST, "image__" + TRUST.replace("/", "__"))]
    if had:
        restore.append((ADDON_PATH, "image__" + ADDON_PATH))
    for path, name in restore:
        data = b(name)
        sha = write_root("image/" + path, data)
        # a restored file is a new file: its inode and mtime changed, so its lines are written again
        sha_text = replace_line(sha_text, path, "%s  %s" % (sha, path), True)
        ids_text = replace_line(ids_text, path, "%s %s" % (ids_of("image/" + path), path), True)
    if not had:
        root("rm -f '%s/image/%s'" % (STAGE, ADDON_PATH))
        sha_text = drop_line(sha_text, ADDON_PATH)
        ids_text = drop_line(ids_text, ADDON_PATH)
    write_root("image.sha256", sha_text.encode(), "0600")
    write_root("image.ids", ids_text.encode(), "0600")
    root("sync")
    print("rolled back from %s" % bdir)


if __name__ == "__main__":
    main()
