# 🔍 Sniffer

**GTFOBins-powered privilege escalation scanner.**  
Paste your `find`, `sudo -l`, or `getcap` output — Sniffer matches vulnerable binaries and shows ready-to-use exploit payloads instantly.

---

## Features

- **Auto-detects** SUID, sudo, and capabilities output automatically
- **Full payloads** pulled from GTFOBins — shell, reverse-shell, file-read, file-write and more
- **`--type` filter** — show only the technique you need (e.g. `--type shell`)
- **5 random themes** — different color style on every launch
- **`-f FILE`** — scan from a saved file
- **`-c`** — read directly from clipboard
- **`-o FILE`** — save clean output to a file
- **`--mode`** — override auto-detection and force suid/sudo/capabilities
- **`-q`** — quiet mode, matches + URLs only
- **`--update`** — refresh the GTFOBins database in one command
- **Stale DB warning** — alerts you when the database is older than 30 days
- **Scan summary** — shows exploitable / noisy / clean counts at the end

---

## Installation

```bash
git clone https://github.com/sniffhaus/sniffer.git
cd sniffer
pip install -r requirements.txt
python3 update_db.py     # build the GTFOBins database
```

---

## Usage

```bash
# Interactive — paste output, press Ctrl+D when done
python3 sniffer.py

# From a file
python3 sniffer.py -f suid_output.txt

# From clipboard
python3 sniffer.py -c

# Only show shell payloads
python3 sniffer.py --type shell

# Multiple technique types
python3 sniffer.py --type shell,reverse-shell

# Force scan mode
python3 sniffer.py --mode sudo -f sudol_output.txt

# Quiet — matches + URLs only, no payloads
python3 sniffer.py -q

# Save output to file
python3 sniffer.py -o report.txt

# Refresh database
python3 sniffer.py --update
```

---

## Supported Input Formats

| Command | Mode |
|---------|------|
| `find / -perm -4000 2>/dev/null` | SUID |
| `sudo -l` | Sudo |
| `getcap -r / 2>/dev/null` | Capabilities |

---

## Technique Types

`shell` · `reverse-shell` · `bind-shell` · `file-read` · `file-write` · `download` · `upload` · `library-load` · `command` · `inherit`

---

## Requirements

- Python 3.7+
- `pyyaml`

---

## License

This project is licensed under the **GNU General Public License v3.0**.  
You are free to use, modify, and distribute this tool — but any derivative  
work must also be released under GPL v3. See [LICENSE](LICENSE) for details.

---

<p align="center">Made with ❤️ by <strong>MrSniffer</strong></p>
