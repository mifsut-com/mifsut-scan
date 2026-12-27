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


# stricter: the product itself (not just the vendor) must be the component to turn an advisory into a finding
STRICT = {"esp-idf": r"\besp-?idf\b", "arduino-esp32": r"arduino[- ]?esp32", "mbedtls": r"mbed ?tls",
          "lwip": r"\blwip\b", "freertos": r"freertos", "zephyr": r"\bzephyr\b"}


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


def _leaves(doc):
    """(path of names from vendor to product, version expression, product_id) for each product in the tree."""
    out = []

    def walk(b, path):
        if not isinstance(b, dict):
            return
        cat, name = b.get("category", ""), str(b.get("name", ""))
        if cat in ("product_version", "product_version_range"):
            out.append((" ".join(path), name, (b.get("product") or {}).get("product_id")))
        for x in b.get("branches", []) or []:
            walk(x, path + ([name] if cat not in ("product_version", "product_version_range") else []))
    for b in (doc.get("product_tree") or {}).get("branches", []) or []:
        walk(b, [])
    return out


def _products(doc):
    return " | ".join(f"{p} {v}" for p, v, _ in _leaves(doc))


def in_range(version, expr):
    """True/False for CSAF/vers expressions: 'vers:intdot/>=2.0.1|<=2.2.1', '<3.1', '2.2.1', 'vers:all/*'."""
    expr = re.sub(r"^vers:[a-z]+/", "", (expr or "").strip())
    if expr in ("*", "all", ""):
        return True
    ok = True
    for part in expr.split("|"):
        m = re.match(r"\s*(>=|<=|>|<|=|!=)?\s*v?([\w.]+)", part)
        if not m:
            return False
        op, v = m[1] or "=", m[2]
        c = vulns.vcmp(version, v)
        ok &= {"=": c == 0, "!=": c != 0, ">=": c >= 0, "<=": c <= 0, ">": c > 0, "<": c < 0}[op]
    return ok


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
        leaves = _leaves(doc)
        for name, comp in names.items():
            hit = [(p, v) for p, v, _ in leaves if re.search(NAMES[name], p, re.I)]
            if not hit:
                continue
            item = {"advisory": aid, "title": doc.get("document", {}).get("title", ""), "url": url,
                    "component": comp.ref(), "date": (tr.get("current_release_date") or "")[:10], "cves": sorted(cves),
                    "products": "; ".join(f"{p} {v}" for p, v in hit)[:300]}
            # the advisory is about the component itself (vendor/product path names it) and our version is in range
            strict = [(p, v) for p, v in hit if re.search(STRICT[name], p, re.I)]
            if comp.version and any(in_range(comp.version, v) for p, v in strict):
                for v in doc.get("vulnerabilities", []):
                    cve = v.get("cve") or aid
                    if cve in by_cve and any(f["component"] == comp.ref() for f in by_cve[cve]):
                        continue
                    summary = " ".join(n.get("text", "") for n in v.get("notes", []) if n.get("category") in ("summary", "description"))
                    score = next((x.get("cvss_v3", {}).get("baseScore") or x.get("cvss_v4", {}).get("baseScore")
                                  for x in v.get("scores", []) if x), None)
                    sev = next((x.get("cvss_v3", {}).get("baseSeverity") or x.get("cvss_v4", {}).get("baseSeverity")
                                for x in v.get("scores", []) if x), None)
                    f = {"id": cve, "component": comp.ref(), "source": "CISA ICS", "cisa": aid, "url": url,
                         "score": score, "severity": (sev or "").lower() or None,
                         "description": (f"{item['title']}: {summary}" if summary else item["title"])[:600],
                         "fixed": None, "published": item["date"], "confidence": f"version in range ({item['products'][:120]})"}
                    findings.append(f)
                    by_cve.setdefault(cve, []).append(f)
                item["in_range"] = True
            mentions.append(item)
    return findings, mentions
