"""Bare-metal and RTOS projects with the third-party code copied into the tree (STM32Cube and similar).

There is no lock file: the versions are read from the vendored headers and sources themselves (FreeRTOS, lwIP,
mbedTLS, FatFs, the STM32 HAL, CMSIS, cJSON, wolfSSL, littlefs, TinyUSB). For STM32CubeMX projects the .ioc file
adds the MCU, the firmware package and the middlewares enabled in the configuration.
"""
import re
from pathlib import Path

from .model import Component

SKIP = {".git", ".pio", "build", "Debug", "Release", "node_modules", ".settings", "managed_components"}


def _defs(text, *names):
    out = []
    for n in names:
        m = re.search(rf"#\s*define\s+{n}\s+\(?\s*(0x[0-9A-Fa-f]+|\d+)[UuLl]*\s*\)?", text)
        if not m:
            return None
        out.append(int(m[1], 16) if m[1].lower().startswith("0x") else int(m[1]))
    return out


def _freertos(t):
    m = re.search(r'tskKERNEL_VERSION_NUMBER\s+"V?([\d.]+)', t)
    return m[1] if m else None


def _lwip(t):
    v = _defs(t, "LWIP_VERSION_MAJOR", "LWIP_VERSION_MINOR", "LWIP_VERSION_REVISION")
    return ".".join(map(str, v)) if v else None


def _mbedtls(t):
    m = re.search(r'MBEDTLS_VERSION_STRING\s+"([^"]+)"', t)
    return m[1] if m else None


def _fatfs(t):
    m = re.search(r"FatFs[^\n]*?\bR0\.(\d+[a-z]?)", t, re.I)
    return f"r0.{m[1]}" if m else None


def _stm32_hal(t, family):
    v = _defs(t, f"__STM32{family}_HAL_VERSION_MAIN", f"__STM32{family}_HAL_VERSION_SUB1", f"__STM32{family}_HAL_VERSION_SUB2")
    return ".".join(map(str, v)) if v else None


def _cmsis(t):
    v = _defs(t, "__CM_CMSIS_VERSION_MAIN", "__CM_CMSIS_VERSION_SUB")
    return ".".join(map(str, v)) if v else None


def _cjson(t):
    v = _defs(t, "CJSON_VERSION_MAJOR", "CJSON_VERSION_MINOR", "CJSON_VERSION_PATCH")
    return ".".join(map(str, v)) if v else None


def _wolfssl(t):
    m = re.search(r'LIBWOLFSSL_VERSION_STRING\s+"([^"]+)"', t)
    return m[1] if m else None


def _littlefs(t):
    m = re.search(r"#define\s+LFS_VERSION\s+0x([0-9a-fA-F]{8})", t)
    return f"{int(m[1][:4], 16)}.{int(m[1][4:], 16)}" if m else None


def _tinyusb(t):
    v = _defs(t, "TUSB_VERSION_MAJOR", "TUSB_VERSION_MINOR", "TUSB_VERSION_REVISION")
    return ".".join(map(str, v)) if v else None


# name, file name, path must contain, extractor, cpes, repo
DETECTORS = [
    ("freertos", "task.h", "freertos", _freertos, ["cpe:2.3:o:amazon:freertos", "cpe:2.3:a:amazon:freertos"],
     "https://github.com/FreeRTOS/FreeRTOS-Kernel"),
    ("lwip", "init.h", "lwip", _lwip, ["cpe:2.3:a:lwip_project:lwip"], "https://git.savannah.nongnu.org/git/lwip.git"),
    ("mbedtls", "build_info.h", "mbedtls", _mbedtls, ["cpe:2.3:a:arm:mbed_tls", "cpe:2.3:a:trustedfirmware:mbed_tls"],
     "https://github.com/Mbed-TLS/mbedtls"),
    ("mbedtls", "version.h", "mbedtls", _mbedtls, ["cpe:2.3:a:arm:mbed_tls", "cpe:2.3:a:trustedfirmware:mbed_tls"],
     "https://github.com/Mbed-TLS/mbedtls"),
    ("fatfs", "ff.h", "", _fatfs, ["cpe:2.3:a:elm-chan:fatfs"], "http://elm-chan.org/fsw/ff/"),
    ("cmsis-core", "cmsis_version.h", "", _cmsis, [], "https://github.com/ARM-software/CMSIS_5"),
    ("cjson", "cJSON.h", "", _cjson, ["cpe:2.3:a:davegamble:cjson", "cpe:2.3:a:cjson_project:cjson"],
     "https://github.com/DaveGamble/cJSON"),
    ("wolfssl", "version.h", "wolfssl", _wolfssl, ["cpe:2.3:a:wolfssl:wolfssl"], "https://github.com/wolfSSL/wolfssl"),
    ("littlefs", "lfs.h", "", _littlefs, [], "https://github.com/littlefs-project/littlefs"),
    ("tinyusb", "tusb_option.h", "", _tinyusb, [], "https://github.com/hathach/tinyusb"),
]
HAL = re.compile(r"^stm32(\w\w)xx_hal\.c$", re.I)


def _files(root):
    stack = [Path(root)]
    while stack:
        d = stack.pop()
        try:
            for p in d.iterdir():
                if p.is_dir():
                    if p.name not in SKIP and not p.is_symlink():
                        stack.append(p)
                else:
                    yield p
        except OSError:
            continue


def read_ioc(root):
    """MCU, firmware package and enabled IPs from an STM32CubeMX .ioc file (or None)."""
    ioc = next(Path(root).glob("*.ioc"), None)
    if not ioc:
        return None
    kv = dict(l.split("=", 1) for l in ioc.read_text(encoding="utf-8", errors="replace").splitlines() if "=" in l)
    ips = sorted(v for k, v in kv.items() if re.fullmatch(r"Mcu\.IP\d+", k))
    return {"file": ioc.name, "mcu": kv.get("Mcu.Name") or kv.get("Mcu.UserName"),
            "package": kv.get("ProjectManager.FirmwarePackage"), "cubemx": kv.get("MxCube.Version"), "ips": ips}


def looks_vendored(root):
    root = Path(root)
    return bool(read_ioc(root)) or (root / "Middlewares").is_dir() or (root / "Drivers").is_dir()


def collect(root):
    """(components, notes) found in the source tree."""
    root = Path(root)
    comps, notes = {}, []
    ioc = read_ioc(root)
    for f in _files(root):
        rel = str(f.relative_to(root))
        low = rel.lower().replace("\\", "/")
        m = HAL.match(f.name)
        if m:
            fam = m[1].upper() + "xx"
            v = _stm32_hal(f.read_text(encoding="utf-8", errors="replace"), fam)
            if v:
                c = Component("component", f"stm32{m[1].lower()}xx-hal-driver", v, owner="STMicroelectronics",
                              source=f"https://github.com/STMicroelectronics/stm32{m[1].lower()}xx_hal_driver",
                              envs={"sources"}, origin=f"{rel} (vendored)")
                comps.setdefault(c.key(), c)
            continue
        for name, fname, inpath, fn, cpes, repo in DETECTORS:
            if f.name != fname or inpath not in low:
                continue
            try:
                v = fn(f.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                v = None
            if not v:
                continue
            kind = "core" if name in ("freertos", "lwip", "mbedtls") else "component"
            c = Component(kind, name, v, source=repo, envs={"sources"}, origin=f"{rel} (vendored)")
            c.cpe = list(cpes)
            if c.key() in comps:
                continue
            same = [x for x in comps.values() if x.name == name]
            if same:
                notes.append(f"two copies of {name} in the tree: {same[0].version} ({same[0].origin}) and {v} ({rel})")
            comps[c.key()] = c
    out = list(comps.values())
    if ioc:
        hal = next((c for c in out if c.name.endswith("-hal-driver")), None)
        for c in out:
            c.envs = {ioc["mcu"] or "stm32"}
        if hal:
            hal.note = f"{ioc['package'] or ''}; MCU {ioc['mcu'] or '?'}; CubeMX {ioc['cubemx'] or '?'}".strip("; ")
        en = {i.upper() for i in ioc["ips"]}
        for c in out:
            key = {"freertos": "FREERTOS", "lwip": "LWIP", "mbedtls": "MBEDTLS", "fatfs": "FATFS"}.get(c.name)
            if key and key not in en:
                c.scope = "optional"
                c.note = (c.note + "; " if c.note else "") + f"copied in the tree but {key} is not enabled in {ioc['file']}"
        notes.append(f"STM32CubeMX project {ioc['file']}: {ioc['mcu']}, {ioc['package']}, middlewares {', '.join(i for i in ioc['ips'] if i in ('FREERTOS', 'LWIP', 'MBEDTLS', 'FATFS', 'USB_DEVICE', 'USB_HOST')) or 'none'}")
    if not out:
        notes.append("no vendored component recognised in the source tree")
    return out, notes
