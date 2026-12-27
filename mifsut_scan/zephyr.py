"""Zephyr and nRF Connect SDK projects: the west manifest (west.yml) pins every repository by revision.

Reads the application's west.yml, follows `import:` into the manifests it pulls in (from the local west workspace if it
is there, otherwise from GitHub at the pinned revision) and lists Zephyr, the SDK and each module with its revision.
If the build folder is present, build/zephyr_modules.txt says which modules were really compiled in.
"""
import re, urllib.request
from pathlib import Path

from .espidf import load_yaml
from .core import CPES as CORE_CPES
from .model import Component

CPES = {"zephyr": ["cpe:2.3:o:zephyrproject:zephyr"]}
UA = {"User-Agent": "mifsut-scan"}
TAG = re.compile(r"^v?(\d+\.\d+(?:\.\d+)?(?:[-+][\w.]+)?)$")


def _get(url):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
            return r.read().decode("utf-8", "replace")
    except Exception:
        return None


def _manifest(text):
    m = (load_yaml(text) or {}).get("manifest") or {}
    return m


def _remotes(m):
    out = {}
    for r in m.get("remotes") or []:
        if isinstance(r, dict) and r.get("name"):
            out[r["name"]] = (r.get("url-base") or "").rstrip("/")
    return out


def _url(p, remotes, defaults):
    if p.get("url"):
        return p["url"].removesuffix(".git")
    remote = p.get("remote") or defaults.get("remote")
    base = remotes.get(remote, "")
    return f"{base}/{p.get('repo-path') or p['name']}" if base else None


def _raw(url, rev, path="west.yml"):
    m = re.match(r"https?://github\.com/([^/]+)/([^/]+)", url or "")
    return f"https://raw.githubusercontent.com/{m[1]}/{m[2]}/{rev}/{path}" if m else None


def _allow(imp):
    """name-allowlist of an import, or None for everything."""
    if isinstance(imp, dict):
        lst = imp.get("name-allowlist")
        return set(lst if isinstance(lst, list) else [lst]) if lst else None
    return None


def read_text(path):
    try:
        return Path(path).read_text(encoding="utf-8")
    except OSError:
        return None


def collect(root, online=True):
    """(components, notes) from west.yml in `root` (the application or manifest repository)."""
    root = Path(root)
    top = next((p for p in [root, *root.parents] if (p / ".west").is_dir()), None)  # local west workspace, if any
    notes, comps, seen = [], {}, set()
    used = None
    for b in [root / "build", *root.glob("build*")]:
        t = read_text(b / "zephyr_modules.txt")
        if t:
            used = {re.match(r'"?([^":]+)', l)[1] for l in t.splitlines() if l.strip()} | {"zephyr"}
            break

    def walk(text, origin, allow, depth):
        if depth > 4 or not text:
            return
        m = _manifest(text)
        remotes, defaults = _remotes(m), m.get("defaults") or {}
        for p in m.get("projects") or []:
            if not isinstance(p, dict) or not p.get("name"):
                continue
            name, rev = p["name"], str(p.get("revision") or defaults.get("revision") or "main")
            if allow is not None and name not in allow:
                continue
            if name in seen:
                continue
            seen.add(name)
            url = _url(p, remotes, defaults)
            key = "zephyr" if name in ("zephyr", "sdk-zephyr") else name
            tm = TAG.match(rev)
            version = tm[1] if tm else rev
            c = Component("core" if key == "zephyr" else "component", key, version, source=url, declared=rev,
                          envs={"west"}, origin=f"{origin}", transitive=depth > 0)
            if key == "zephyr" and ("sdk-zephyr" in (url or "") or name == "sdk-zephyr" or "ncs" in version):
                c.note = ("Nordic fork of Zephyr (nRF Connect SDK): Nordic backports fixes, so upstream version ranges "
                          "may flag issues already fixed in this fork - check Nordic's advisories")
            if re.match(r"^(main|master|develop|HEAD)$", rev):
                c.note = (c.note + "; " if c.note else "") + f"revision '{rev}' is a branch, not pinned"
            if used is not None and key not in used and name not in used:
                c.scope = "optional"
                c.note = (c.note + "; " if c.note else "") + "in the workspace, not in this build"
            comps[c.key()] = c
            if p.get("import"):
                sub = None
                local = (top / (p.get("path") or name) / "west.yml") if top else None
                if local and local.is_file():
                    sub, how = read_text(local), "west workspace"
                elif online and url:
                    sub, how = _get(_raw(url, rev)), "GitHub"
                    if sub is None:
                        notes.append(f"could not fetch the manifest imported by {name}@{rev}")
                else:
                    notes.append(f"{name}@{rev} imports more projects: run `west update` or allow network access")
                walk(sub, f"{name}@{rev} west.yml ({how})", _allow(p["import"]), depth + 1)

    text = read_text(root / "west.yml")
    walk(text, "west.yml", None, 0)
    out = list(comps.values())
    for c in out:  # modules we can match: mbedTLS (version from its header at the pinned commit when it is not a tag)
        if c.name == "mbedtls":
            if not TAG.match(c.declared or "") and online and c.source:
                hdr = _get(_raw(c.source, c.declared, "include/mbedtls/build_info.h")) or _get(_raw(c.source, c.declared, "include/mbedtls/version.h"))
                mv = re.search(r'MBEDTLS_VERSION_STRING\s+"([^"]+)"', hdr or "")
                if mv:
                    c.version, c.origin = mv[1], c.origin + " + mbedtls header"
            if TAG.match(c.version or ""):
                c.cpe = list(CORE_CPES["mbedtls"])
    z = next((c for c in out if c.name == "zephyr"), None)
    if z:
        z.cpe = list(CPES["zephyr"])
        if top and (top / "zephyr" / "VERSION").is_file():
            v = dict(re.findall(r"(\w+)\s*=\s*(\S*)", read_text(top / "zephyr" / "VERSION")))
            z.version = f"{v.get('VERSION_MAJOR')}.{v.get('VERSION_MINOR')}.{v.get('PATCHLEVEL')}"
            z.origin += " + zephyr/VERSION"
        if not TAG.match(z.declared or "") and z.version == z.declared:
            notes.append(f"zephyr is pinned to {z.declared[:12]}, not a release tag: vulnerability ranges cannot be checked")
    if used is None and len(out) > 5:
        notes.append("no build/zephyr_modules.txt: every module in the workspace is listed (build once to keep only the ones compiled in)")
    return out, notes
