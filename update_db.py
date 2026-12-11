#!/usr/bin/env python3
import json
import re
import urllib.request
import yaml
from concurrent.futures import ThreadPoolExecutor

API_URL = "https://gtfobins.org/api.json"
REPO_API = "https://api.github.com/repos/GTFOBins/GTFOBins.github.io/git/trees/master?recursive=1"
RAW_BASE = "https://raw.githubusercontent.com/GTFOBins/GTFOBins.github.io/master/"
OUTPUT_FILE = "gtfobins_db.json"
TARGET_CATEGORIES = ("suid", "sudo", "capabilities")


def fetch_url(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Sniffer-Updater"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def extract_contexts_from_obj(data):
    """Recursively finds 'suid', 'sudo', or 'capabilities' keys inside an entry."""
    found = set()
    if isinstance(data, dict):
        for k, v in data.items():
            if k.lower() in TARGET_CATEGORIES:
                found.add(k.lower())
            found.update(extract_contexts_from_obj(v))
    elif isinstance(data, list):
        for item in data:
            found.update(extract_contexts_from_obj(item))
    return sorted(found)


_FUNC_PRIORITY = ["shell", "sudo", "suid", "reverse-shell", "command",
                   "bind-shell", "file-read", "file-write", "library-load"]


def parse_payloads(content, categories):
    """Extract code examples from a GTFOBins entry file.

    Each file is a bare YAML document (starts with ---, ends with ...).
    Categories appear as keys under a per-technique 'contexts' dict,
    optionally with a context-specific code override.
    """
    try:
        data = yaml.safe_load(content)
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}

    result = {cat: [] for cat in categories}
    functions = data.get("functions", {}) if isinstance(data, dict) else {}

    sorted_funcs = sorted(
        functions.items(),
        key=lambda x: _FUNC_PRIORITY.index(x[0]) if x[0] in _FUNC_PRIORITY else len(_FUNC_PRIORITY),
    )

    for func_type, entries in sorted_funcs:
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            base_code = entry.get("code", "").strip()
            contexts = entry.get("contexts", {})
            if not isinstance(contexts, dict):
                continue
            for cat in categories:
                if cat not in contexts:
                    continue
                ctx_val = contexts[cat]
                # Prefer context-specific override code when present
                if isinstance(ctx_val, dict) and ctx_val.get("code"):
                    code = ctx_val["code"].strip()
                elif base_code:
                    code = base_code
                else:
                    continue
                result[cat].append({"type": func_type, "code": code})

    return {cat: v for cat, v in result.items() if v}


def build_from_api():
    print("[*] Downloading GTFOBins api.json...")
    raw = json.loads(fetch_url(API_URL))
    entries = raw.get("executables", raw) if isinstance(raw, dict) else {}

    binary_cats = {}
    for binary_name, details in entries.items():
        categories = extract_contexts_from_obj(details)
        if categories:
            binary_cats[binary_name] = categories

    print(f"[*] Fetching payloads for {len(binary_cats)} binaries...")

    def fetch_binary(item):
        name, categories = item
        try:
            content = fetch_url(f"{RAW_BASE}_gtfobins/{name}")
            payloads = parse_payloads(content, categories)
        except Exception:
            payloads = {}
        return name, categories, payloads

    db = {}
    with ThreadPoolExecutor(max_workers=15) as executor:
        for name, categories, payloads in executor.map(fetch_binary, binary_cats.items()):
            db[name] = {
                "categories": categories,
                "url": f"https://gtfobins.org/gtfobins/{name}/",
                "payloads": payloads,
            }
    return db


def process_github_file(path):
    binary_name = path.split("/")[-1]
    try:
        content = fetch_url(RAW_BASE + path)
        found = [
            cat for cat in TARGET_CATEGORIES
            if re.search(rf"^\s*{cat}\s*:", content, re.MULTILINE)
        ]
        if found:
            payloads = parse_payloads(content, found)
            return binary_name, found, payloads
    except Exception:
        pass
    return None


def build_from_github():
    print("[*] Falling back to GitHub repository tree...")
    tree_data = json.loads(fetch_url(REPO_API))
    files = [
        item["path"]
        for item in tree_data.get("tree", [])
        if item["path"].startswith("_gtfobins/") and item["type"] == "blob"
    ]
    print(f"[*] Scanning {len(files)} entries...")
    db = {}
    with ThreadPoolExecutor(max_workers=15) as executor:
        for result in executor.map(process_github_file, files):
            if result:
                name, categories, payloads = result
                db[name] = {
                    "categories": categories,
                    "url": f"https://gtfobins.org/gtfobins/{name}/",
                    "payloads": payloads,
                }
    return db


def main():
    try:
        db = build_from_api()
    except Exception as e:
        print(f"[!] API fetch failed ({e}), switching to GitHub fallback...")
        db = build_from_github()

    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(dict(sorted(db.items())), f, indent=2)

    print(f"[+] Done! Saved {len(db)} binaries to {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
