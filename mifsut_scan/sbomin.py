"""Read an existing CycloneDX SBOM (ours or another tool's) back into components.

Lets `mifsut-scan --sbom file.cdx.json --check` and the monitoring service work on the SBOM a
manufacturer already has, without the source tree.
"""
import json, re
from pathlib import Path

from .core import CPES, REPOS
from .model import Component

# names other tools use for the components we know how to match
ALIASES = {
    "esp-idf": "esp-idf", "esp_idf": "esp-idf", "espidf": "esp-idf",
    "arduino-esp32": "arduino-esp32", "framework-arduinoespressif32": "arduino-esp32",
    "mbedtls": "mbedtls", "mbed tls": "mbedtls", "mbed-tls": "mbedtls",
    "lwip": "lwip",
    "zephyr": "zephyr", "freertos-kernel": "freertos", "freertos": "freertos",
}
GH = re.compile(r"https?://github\.com/([^/]+)/([^/#?]+?)(?:\.git)?/?$")


def _prop(c, name):
    return next((p.get("value") for p in c.get("properties", []) if p.get("name") in (f"mifsut-scan:{name}", f"fw-sbom:{name}")), None)


def load(path):
    """(components, project name) from a CycloneDX JSON file."""
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if doc.get("bomFormat") != "CycloneDX":
        raise ValueError("not a CycloneDX JSON document")
    project = ((doc.get("metadata") or {}).get("component") or {}).get("name") or Path(path).stem
    comps = {}
    for c in doc.get("components", []):
        name = c.get("name") or ""
        key = ALIASES.get(name.lower(), name)
        kind = _prop(c, "kind") or ("core" if key in CPES else ("framework" if c.get("type") == "framework" else "library"))
        source = next((r.get("url") for r in c.get("externalReferences", []) if r.get("type") in ("vcs", "distribution")), None)
        comp = Component(kind, key, c.get("version"), owner=c.get("group"), source=source or REPOS.get(key),
                         declared=_prop(c, "declared"), origin=_prop(c, "origin") or "imported SBOM",
                         transitive=_prop(c, "transitive") == "true", purl=c.get("purl"), note=_prop(c, "note"))
        if not comp.source and comp.purl:
            m = re.match(r"pkg:github/([^/]+)/([^@]+)@", comp.purl)
            if m:
                comp.source = f"https://github.com/{m[1]}/{m[2]}"
        envs = _prop(c, "environments")
        comp.envs = set(envs.split(",")) if envs else {"sbom"}
        comp.cpe = list(CPES.get(key, []))
        if not comp.cpe and c.get("cpe"):
            p = c["cpe"].split(":")
            if len(p) > 4:
                comp.cpe = [":".join(p[:5])]
        comps[c.get("bom-ref") or comp.ref()] = comp
    for d in doc.get("dependencies", []):
        parent = comps.get(d.get("ref"))
        if parent:
            parent.depends_on |= {comps[x].ref() for x in d.get("dependsOn", []) if x in comps}
    notes = [p.get("value") for p in (doc.get("metadata") or {}).get("properties", []) if p.get("name", "").endswith(":note")]
    return list(comps.values()), project, notes
