"""CISA ICS advisories (CSAF 2.0, public GitHub mirror cisagov/CSAF).

Two kinds of match, both free and offline after the first download (cached):
- the advisory lists a CVE we already found for a component -> the finding is enriched with it;
- the advisory's product tree names a component we ship (e.g. Espressif ESP-IDF, lwIP, Mbed TLS)
  -> it is reported as "ICS advisory mentions <component>" for a person to read.
"""
import csv, io, re, time

from . import vulns

BASE = "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/"

# component name -> words that identify it in a product tree
NAMES = {
    "esp-idf": r"\besp-?idf\b|espressif",
    "arduino-esp32": r"arduino[- ]?esp32|espressif",
    "mbedtls": r"mbed ?tls",
    "lwip": r"\blwip\b",
    "freertos": r"freertos",
    "zephyr": r"\bzephyr\b",
}


def _changes(refresh=False):
    def fetch():
        import urllib.request
        req = urllib.request.Request(BASE + "changes.csv", headers=vulns.UA)
        with urllib.request.urlopen(req, timeout=60) as r:
            text = r.read().decode("utf-8")
        return [row for row in csv.reader(io.StringIO(text)) if len(row) == 2]
    return vulns._cached("cisa-changes.json", fetch, refresh)


def advisories(days=365, refresh=False, limit=None):
    """CSAF documents published or updated in the last `days` days (cached one by one)."""
    cutoff = time.strftime("%Y-%m-%d", time.gmtime(time.time() - days * 86400))
    out = []
    for path, ts in _changes(refresh):
        if ts[:10] < cutoff:
            continue
        name = "cisa-" + path.replace("/", "_").removesuffix(".json") + "-" + re.sub(r"\D", "", ts)[:14] + ".json"
        try:  # a document only changes when its timestamp does: cache it forever under that name
            doc = vulns._cached(name, lambda p=path: vulns._http(BASE + p), ttl=10**10) or {}
        except vulns.Offline:
            continue
        out.append(doc)
        if limit and len(out) >= limit:
            break
    return out


def _products(doc):
    names = []

    def walk(b):
        if isinstance(b, dict):
            if b.get("name"):
                names.append(str(b["name"]))
            for x in b.get("branches", []) or []:
                walk(x)
            if b.get("product", {}).get("name"):
                names.append(b["product"]["name"])
    for b in (doc.get("product_tree") or {}).get("branches", []) or []:
        walk(b)
    return " | ".join(names)


def match(components, findings, days=365, refresh=False):
    """(enriched findings, list of advisories that mention our components)."""
    by_cve = {}
    for f in findings:
        by_cve.setdefault(f["id"], []).append(f)
    mentions = []
    names = {c.name: c for c in components if c.name in NAMES}
    for doc in advisories(days, refresh):
        tr = doc.get("document", {}).get("tracking", {})
        aid = tr.get("id", "")
        url = next((r.get("url") for r in doc.get("document", {}).get("references", []) if "cisa.gov" in (r.get("url") or "")),
                   f"https://www.cisa.gov/news-events/ics-advisories/{aid.lower()}")
        cves = {v.get("cve") for v in doc.get("vulnerabilities", []) if v.get("cve")}
        for cve in cves & by_cve.keys():
            for f in by_cve[cve]:
                f["source"] = ", ".join(sorted(set(f["source"].split(", ")) | {"CISA ICS"}))
                f["cisa"] = aid
        prods = _products(doc)
        for name, comp in names.items():
            if re.search(NAMES[name], prods, re.I):
                mentions.append({"advisory": aid, "title": doc.get("document", {}).get("title", ""), "url": url,
                                 "component": comp.ref(), "date": (tr.get("current_release_date") or "")[:10],
                                 "cves": sorted(cves)})
    return findings, mentions
