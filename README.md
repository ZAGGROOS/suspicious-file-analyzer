# Suspicious File Analyzer

> **Suspicious File Analyzer** is a free, defensive Python static-analysis tool that inspects a suspicious file *without ever running it*: SHA-256/MD5 hashes, real file type vs. extension mismatch, double-extension tricks, Shannon entropy, and suspicious embedded strings — with a plain-language risk verdict. No dependencies.

**Topics:** `malware-analysis` `static-analysis` `cybersecurity` `python` `infosec` `security-tools` `file-analysis`

A defensive **static analysis** tool: it examines any suspicious file **without running it at all**, and gives you a simple report to help you decide: open it, or delete it?

## What does it check?

| Check | What it reveals |
|---|---|
| SHA-256 / MD5 hashes | Match the file against known files — search the hash on VirusTotal |
| Real type from the internal signature | A file named `photo.jpg` that is really an EXE in disguise |
| Double extension | The classic `invoice.pdf.exe` trick |
| Filename tricks | Hidden direction-control (RTLO) characters that fake the visible extension, spaces pushing the real extension out of view, trailing space/dot |
| Disguised scripts | Script content (shebang / PHP) hiding behind a document or image name |
| Entropy | Tightly packed/encrypted content that may hide a payload |
| Suspicious words | System commands, URLs and download tools hidden inside the file |

## Usage

You only need Python 3 — no external libraries.

```bash
python3 file_analyzer.py /path/to/suspicious-file

# Summarize a server/auth log: failed logins, 5xx errors, top IPs,
# and a flag when one IP looks like a brute-force source
python3 file_analyzer.py --log /var/log/auth.log
```

## Example verdicts

- **RED — Likely dangerous:** do not open it — check its hash first, or delete it
- **YELLOW — Needs caution:** verify the source and VirusTotal before opening
- **GREEN — No visible signs:** the first check is clean, but it is not an absolute guarantee

## Testing

```bash
python3 -m unittest -v
```

The tests cover a plain clean file, a disguised executable, a double-extension file, and a genuine Linux ELF file (which must **not** be flagged as disguised).

## Golden rules for any strange file

1. Never run an executable that arrived from a source you do not trust — no matter how tempting its name
2. The visible extension lies often; the real type is known from inside the file
3. The SHA-256 hash is the file's "real name" — search it before any decision
4. Be suspicious of password-protected archives sent in the same message — a common trick to bypass scanning

## Disclaimer

An educational, defensive tool for first-pass analysis — not a replacement for an up-to-date antivirus.
The tool never executes or modifies the file — it only reads it.

## License

MIT — use it, modify it and share it freely with attribution.
