#!/usr/bin/env python3
import argparse
import json
import os
import random
import re
import subprocess
import sys
import time
from io import StringIO

DB_FILE       = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gtfobins_db.json")
UPDATE_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "update_db.py")

NOISY_DEFAULTS = {
    "chfn", "chsh", "gpasswd", "mount", "newgrp", "passwd",
    "pkexec", "su", "sudo", "umount", "fusermount", "fusermount3"
}

GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
RED    = "\033[91m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
RESET  = "\033[0m"

ANSI_RE = re.compile(r"\033\[[0-9;]*m")

VALID_TYPES = {
    "shell", "sudo", "suid", "reverse-shell", "bind-shell", "command",
    "file-read", "file-write", "file-upload", "file-download",
    "library-load", "download", "upload", "inherit",
}


# ─── banner themes ───────────────────────────────────────────────────────────

def _bar_gradient(w):
    return "░▒▓" + "█" * max(0, w - 6) + "▓▒░"

def _bar_double(w):
    return "╔" + "═" * max(0, w - 2) + "╗", "╚" + "═" * max(0, w - 2) + "╝"

def _bar_solid(w):
    return "▄" * w, "▀" * w

def _bar_thick(w):
    return "━" * w

def _bar_sparse(w):
    unit = "─ · "
    return (unit * (w // len(unit) + 1))[:w]


_THEMES = [
    # 0 — Matrix  (classic green / red gradient bars)
    dict(
        art    = "\033[92m\033[1m",
        bar    = "\033[91m\033[1m",
        author = "\033[93m\033[1m",
        make_bars = lambda w: (_bar_gradient(w), _bar_gradient(w)),
        fmt    = "[>_ {}]",
    ),
    # 1 — Cyber  (cyan art / magenta double-line box)
    dict(
        art    = "\033[96m\033[1m",
        bar    = "\033[95m\033[1m",
        author = "\033[97m\033[1m",
        make_bars = lambda w: _bar_double(w),
        fmt    = "< {} />",
    ),
    # 2 — Inferno  (yellow art / red half-block bars)
    dict(
        art    = "\033[93m\033[1m",
        bar    = "\033[91m\033[1m",
        author = "\033[91m\033[1m",
        make_bars = lambda w: _bar_solid(w),
        fmt    = ">> {} <<",
    ),
    # 3 — Arctic  (white art / cyan dash lines)
    dict(
        art    = "\033[97m\033[1m",
        bar    = "\033[96m\033[1m",
        author = "\033[96m\033[1m",
        make_bars = lambda w: (_bar_sparse(w), _bar_sparse(w)),
        fmt    = "~~ {} ~~",
    ),
    # 4 — Neon  (magenta art / yellow solid bars)
    dict(
        art    = "\033[95m\033[1m",
        bar    = "\033[93m\033[1m",
        author = "\033[92m\033[1m",
        make_bars = lambda w: ("▓" * w, "▓" * w),
        fmt    = "[ {} ]",
    ),
]


def print_banner():
    art = [
        "███████╗███╗   ██╗██╗███████╗███████╗███████╗██████╗ ",
        "██╔════╝████╗  ██║██║██╔════╝██╔════╝██╔════╝██╔══██╗",
        "███████╗██╔██╗ ██║██║█████╗  █████╗  █████╗  ██████╔╝",
        "╚════██║██║╚██╗██║██║██╔══╝  ██╔══╝  ██╔══╝  ██╔══██╗",
        "███████║██║ ╚████║██║██║     ██║     ███████╗██║  ██║",
        "╚══════╝╚═╝  ╚═══╝╚═╝╚═╝     ╚═╝     ╚══════╝╚═╝  ╚═╝",
    ]

    theme   = random.choice(_THEMES)
    art_w   = max(len(l) for l in art)
    pad     = "  "
    bars    = theme["make_bars"](art_w)
    top_bar = bars[0] if isinstance(bars, tuple) else bars
    bot_bar = bars[1] if isinstance(bars, tuple) else bars
    author  = theme["fmt"].format("MrSniffer")
    apad    = " " * ((art_w - len(author)) // 2)

    print()
    print(f"{pad}{theme['bar']}{top_bar}{RESET}")
    print()
    for line in art:
        print(f"{pad}{theme['art']}{line}{RESET}")
    print()
    print(f"{pad}{theme['bar']}{bot_bar}{RESET}")
    print()
    print(f"{pad}{apad}{theme['author']}{author}{RESET}")
    print()


# ─── helpers ─────────────────────────────────────────────────────────────────

def strip_ansi(text):
    return ANSI_RE.sub("", text)


class Tee:
    """Writes to stdout and captures plain text for file output."""
    def __init__(self):
        self._buf  = StringIO()
        self._orig = sys.stdout

    def write(self, text):
        self._orig.write(text)
        self._buf.write(strip_ansi(text))

    def flush(self):
        self._orig.flush()

    def save(self, path):
        with open(path, "w", encoding="utf-8") as f:
            f.write(self._buf.getvalue())


def load_db():
    if not os.path.exists(DB_FILE):
        print(f"{RED}[!] Database not found. Run with --update first.{RESET}")
        sys.exit(1)
    age_days = (time.time() - os.path.getmtime(DB_FILE)) / 86400
    if age_days > 30:
        print(f"{YELLOW}[!] Database is {int(age_days)} days old — run --update to refresh.{RESET}\n")
    with open(DB_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def detect_mode(raw_text):
    if re.search(r"cap_[a-z_]+[=+]", raw_text):
        return "capabilities"
    if re.search(r"\((ALL|root)[^)]*\)", raw_text, re.IGNORECASE) or "NOPASSWD:" in raw_text:
        return "sudo"
    return "suid"


def normalize_name(binary_name):
    candidates = [binary_name]
    no_ext = binary_name.split(".")[0]
    if no_ext not in candidates:
        candidates.append(no_ext)
    no_digits = re.sub(r"[0-9.]+$", "", no_ext)
    if no_digits and no_digits not in candidates:
        candidates.append(no_digits)
    return candidates


def extract_paths(raw_text, mode):
    paths = []
    for line in raw_text.splitlines():
        line = line.strip()
        if not line:
            continue
        if mode == "capabilities":
            part = line.split("=")[0].split()[0]
            if part.startswith("/"):
                paths.append(part)
        elif mode == "sudo":
            if ")" in line:
                after_tuple = line.split(")", 1)[1]
                after_tuple = re.sub(r"\b(NOPASSWD|PASSWD|SETENV|NOSETENV)\s*:", "", after_tuple)
                for cmd in after_tuple.split(","):
                    tokens = cmd.strip().split()
                    if tokens and tokens[0].startswith("/"):
                        paths.append(tokens[0])
        else:
            if " -> " in line:
                line = line.split(" -> ")[0].strip()
            match = re.search(r"(/[^\s]+)$", line)
            if match:
                paths.append(match.group(1))
    return sorted(set(paths))


def run_update():
    print(f"{CYAN}[*] Updating GTFOBins database...{RESET}")
    result = subprocess.run([sys.executable, UPDATE_SCRIPT])
    sys.exit(result.returncode)


def read_clipboard():
    for cmd in (
        ["xclip", "-o", "-selection", "clipboard"],
        ["xsel", "--clipboard", "--output"],
    ):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            if r.returncode == 0 and r.stdout.strip():
                return r.stdout
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
    return None


# ─── CLI ─────────────────────────────────────────────────────────────────────

def parse_args():
    parser = argparse.ArgumentParser(
        prog="sniffer",
        description="Sniff vulnerable binaries using the GTFOBins database.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  python3 sniffer.py                        # paste output, Ctrl+D to finish\n"
            "  python3 sniffer.py -f output.txt          # read from file\n"
            "  python3 sniffer.py -c                     # read from clipboard\n"
            "  python3 sniffer.py --mode sudo            # force sudo mode\n"
            "  python3 sniffer.py --type shell           # only shell techniques\n"
            "  python3 sniffer.py --type shell,file-read # shell + file-read\n"
            "  python3 sniffer.py -q                     # matches + URLs only\n"
            "  python3 sniffer.py -o report.txt          # save output to file\n"
            "  python3 sniffer.py --update               # refresh the database\n"
        ),
    )
    src = parser.add_mutually_exclusive_group()
    src.add_argument(
        "--file", "-f",
        metavar="FILE",
        help="read binary list from a saved file instead of pasting",
    )
    src.add_argument(
        "--clipboard", "-c",
        action="store_true",
        help="read binary list from the system clipboard (requires xclip or xsel)",
    )
    parser.add_argument(
        "--mode", "-m",
        choices=["suid", "sudo", "capabilities"],
        help="override auto-detection and force a specific scan mode",
    )
    parser.add_argument(
        "--type", "-t",
        dest="types",
        metavar="TYPE[,TYPE]",
        help=(
            "comma-separated technique types to show "
            "(e.g. shell, reverse-shell, file-read). default: all"
        ),
    )
    parser.add_argument(
        "--quiet", "-q",
        action="store_true",
        help="print matches and URLs only — no payloads",
    )
    parser.add_argument(
        "--output", "-o",
        metavar="FILE",
        help="save output to a file (ANSI colors stripped)",
    )
    parser.add_argument(
        "--update",
        action="store_true",
        help="update the GTFOBins database then exit",
    )
    return parser.parse_args()


# ─── main ────────────────────────────────────────────────────────────────────

def _run(args):
    if args.update:
        run_update()

    is_tty         = sys.stdin.isatty()
    use_flag_input = bool(args.file or args.clipboard)
    if is_tty or use_flag_input:
        print_banner()

    # ── read input ──
    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8", errors="ignore") as fh:
                raw_input = fh.read()
            print(f"{DIM}[*] Loaded {len(raw_input.splitlines())} lines from {args.file}{RESET}\n")
        except OSError as e:
            print(f"{RED}[!] Cannot read file: {e}{RESET}")
            sys.exit(1)

    elif args.clipboard:
        raw_input = read_clipboard()
        if raw_input is None:
            print(f"{RED}[!] Clipboard empty or xclip/xsel not found.{RESET}")
            sys.exit(1)
        print(f"{DIM}[*] Read {len(raw_input.splitlines())} lines from clipboard{RESET}\n")

    else:
        if is_tty:
            print(f"{DIM}Paste your find, sudo -l, or getcap output below.")
            print(f"Press Ctrl+D on a new line when finished:{RESET}\n")
        raw_input = sys.stdin.read()
        if is_tty:
            print()

    if not raw_input.strip():
        print(f"{RED}[-] Nothing to scan.{RESET}")
        return

    # ── tee for -o ──
    tee = None
    if args.output:
        tee = Tee()
        sys.stdout = tee

    # ── type filter ──
    type_filter = None
    if args.types:
        type_filter = {t.strip().lower() for t in args.types.split(",")}
        unknown = type_filter - VALID_TYPES
        if unknown:
            print(f"{YELLOW}[!] Unknown type(s): {', '.join(sorted(unknown))}{RESET}")
            print(f"    Valid: {', '.join(sorted(VALID_TYPES))}\n")

    # ── detect & extract ──
    db    = load_db()
    mode  = args.mode if args.mode else detect_mode(raw_input)
    paths = extract_paths(raw_input, mode)

    mode_label = f"{mode.upper()}{DIM} (forced){RESET}" if args.mode else mode.upper()
    print(f"{BOLD}[*] Mode:{RESET} {CYAN}{mode_label}{RESET}")
    print(f"{BOLD}[*] Paths found:{RESET} {len(paths)}", end="")
    if type_filter:
        print(f"  {DIM}(filter: {', '.join(sorted(type_filter))}){RESET}", end="")
    print()

    if not paths:
        print(f"{RED}[-] No binary paths found in input.{RESET}")
        return

    # ── match against DB ──
    high_priority = []
    noisy         = []
    clean         = 0

    for full_path in paths:
        bin_name = os.path.basename(full_path)
        matched  = False
        for candidate in normalize_name(bin_name):
            if candidate in db and mode in db[candidate]["categories"]:
                url      = f"{db[candidate]['url']}#{mode}"
                payloads = db[candidate].get("payloads", {}).get(mode, [])
                if type_filter:
                    payloads = [p for p in payloads if p["type"] in type_filter]
                if mode == "suid" and candidate in NOISY_DEFAULTS:
                    noisy.append((full_path, candidate, url, payloads))
                else:
                    high_priority.append((full_path, candidate, url, payloads))
                matched = True
                break
        if not matched:
            clean += 1

    # ── print results ──
    if high_priority:
        print(f"\n{BOLD}{GREEN}[+] MATCHES FOUND ({len(high_priority)}):{RESET}")
        for full_path, matched_key, url, payloads in high_priority:
            print(f"  {GREEN}>>> {full_path}{RESET}  {DIM}({matched_key}){RESET}")
            print(f"      {YELLOW}{url}{RESET}")
            if not args.quiet:
                if payloads:
                    for entry in payloads:
                        print(f"\n      {CYAN}{BOLD}[{entry['type']}]{RESET}")
                        for line in entry["code"].splitlines():
                            print(f"        {DIM}{line}{RESET}")
                elif type_filter:
                    print(f"      {DIM}(no '{', '.join(sorted(type_filter))}' techniques — try without --type){RESET}")
                else:
                    print(f"      {DIM}(no payload in DB — see URL above){RESET}")
            print()
    else:
        print(f"\n{YELLOW}[-] No {mode.upper()} matches found in GTFOBins.{RESET}")

    # ── summary ──
    total = len(paths)
    hits  = len(high_priority)
    print(
        f"{DIM}[─] {total} scanned  ·  "
        f"{GREEN if hits else ''}{hits} exploitable{RESET}{DIM}  ·  "
        f"{len(noisy)} noisy  ·  {clean} clean{RESET}"
    )

    if noisy:
        print(f"{DIM}[~] Default SUID ignored: {', '.join(x[1] for x in noisy)}{RESET}")

    # ── save file ──
    if tee:
        sys.stdout = tee._orig
        tee.save(args.output)
        print(f"{GREEN}[+] Output saved to:{RESET} {args.output}")


def main():
    args = parse_args()
    try:
        _run(args)
    except KeyboardInterrupt:
        print(f"\n{YELLOW}[!] Aborted.{RESET}")
        sys.exit(0)


if __name__ == "__main__":
    main()
