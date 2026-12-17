#!/usr/bin/env python3
"""
Suspicious File Analyzer
A defensive static-analysis tool: it inspects a file WITHOUT ever running it.

What it does:
  - Computes file hashes (SHA-256 / MD5) to compare against malware databases
  - Detects the file's real type from its internal signature and compares it
    with its extension (a file named photo.jpg that is really an executable
    is a classic danger sign)
  - Measures entropy: tightly packed/encrypted content can hide a payload
  - Searches for suspicious words inside the file (system commands, URLs,
    download tools...)
  - Gives a first verdict: looks clean / needs caution / likely dangerous

Usage:
  python3 file_analyzer.py <path-to-file>
  python3 file_analyzer.py --log <path-to-log-file>   # summarize a server/auth log
"""
import hashlib
import math
import os
import re
import sys
from collections import Counter

# Common file signatures: (leading bytes, name, expected extensions)
SIGNATURES = [
    (b"MZ", "Windows executable (EXE/DLL)", {".exe", ".dll", ".scr", ".com"}),
    (b"\x7fELF", "Linux executable (ELF)", {"", ".elf", ".so", ".bin"}),
    (b"%PDF", "PDF document", {".pdf"}),
    (b"PK\x03\x04", "ZIP archive (or APK/JAR/new Office)", {".zip", ".apk", ".jar", ".docx", ".xlsx", ".pptx"}),
    (b"\xff\xd8\xff", "JPEG image", {".jpg", ".jpeg"}),
    (b"\x89PNG", "PNG image", {".png"}),
    (b"GIF8", "GIF image", {".gif"}),
    (b"\xd0\xcf\x11\xe0", "Old Office document (may contain macros)", {".doc", ".xls", ".ppt", ".msi"}),
    (b"Rar!", "RAR archive", {".rar"}),
    (b"\x1f\x8b", "GZIP archive", {".gz", ".tgz"}),
]

SUSPICIOUS_WORDS = [
    "powershell", "cmd.exe", "rundll32", "certutil", "bitsadmin",
    "invoke-expression", "downloadstring", "frombase64string",
    "vba", "autoopen", "shell(", "wscript", "cscript",
    "http://", "https://", ".onion", "base64",
]

EXECUTABLE_EXTS = {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar", ".msi", ".apk"}
SCRIPT_EXTS = {".sh", ".py", ".pl", ".rb", ".php", ".ps1", ".bat", ".cmd", ".vbs", ".js"}
DOC_IMAGE_EXTS = {".pdf", ".jpg", ".jpeg", ".png", ".gif", ".doc", ".docx", ".txt", ".xls", ".xlsx"}
# Unicode bidi controls: the classic RTLO trick makes "invoice[RTLO]fdp.exe"
# display as "invoiceexe.pdf" — the real extension is hidden in plain sight.
BIDI_CONTROLS = {"\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
                 "\u2066", "\u2067", "\u2068", "\u2069"}


def filename_tricks(name: str):
    """Detect deceptive filename tricks; returns a list of (risk, note)."""
    found = []
    if any(c in name for c in BIDI_CONTROLS):
        found.append((50, "RED: The filename contains a hidden direction-control character (RTLO trick) - the visible name/extension is faked. Treat as dangerous."))
    if re.search(r"\s{2,}\.[a-z0-9]+$", name, re.I):
        found.append((30, "RED: Many spaces before the extension - a trick to push the real extension out of view."))
    if name != name.strip() or name.endswith("."):
        found.append((20, "YELLOW: The filename ends with a space or dot - Windows silently strips these, which can hide the real type."))
    return found


def script_disguise(path: str, ext: str):
    """Detect script content (shebang / PHP tag) hiding behind a harmless name."""
    with open(path, "rb") as f:
        head = f.read(64)
    is_script = head.startswith(b"#!") or head.lstrip().lower().startswith(b"<?php")
    if not is_script:
        return None
    if ext in DOC_IMAGE_EXTS:
        return (50, "RED: The content is a script (shebang/PHP) but the name pretends to be a document/image - a disguised script!")
    if ext not in SCRIPT_EXTS:
        return (20, "YELLOW: The content is a script (shebang/PHP) without a script extension - only run it if you fully trust its source.")
    return None
# Double-extension trick: looks like a document, is actually executable
DOUBLE_EXT_RE = re.compile(r"\.(pdf|jpg|jpeg|png|doc|docx|txt|xls|xlsx)\.(exe|scr|bat|cmd|ps1|vbs|js)$", re.I)


def file_hashes(path: str):
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            sha256.update(chunk)
            md5.update(chunk)
    return sha256.hexdigest(), md5.hexdigest()


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def detect_type(path: str):
    with open(path, "rb") as f:
        head = f.read(8)
    for sig, name, exts in SIGNATURES:
        if head.startswith(sig):
            return name, exts
    return "Unknown from signature", None


def extract_suspicious(path: str, limit_bytes: int = 5 * 1024 * 1024):
    with open(path, "rb") as f:
        data = f.read(limit_bytes)
    text = data.decode("latin-1", errors="ignore").lower()
    found = sorted({w for w in SUSPICIOUS_WORDS if w in text})
    return found, data


def analyze_file(path: str) -> dict:
    """Pure analysis logic, separated from printing so it can be tested."""
    name = os.path.basename(path)
    ext = os.path.splitext(name)[1].lower()
    size = os.path.getsize(path)
    risk = 0
    notes = []

    sha256, md5 = file_hashes(path)
    real_type, expected_exts = detect_type(path)

    # 0) Deceptive filename tricks (RTLO, hidden extension, trailing space/dot)
    for points, note in filename_tricks(name):
        risk += points
        notes.append(note)

    # 0b) Script content disguised behind a harmless name
    disguise = script_disguise(path, ext)
    if disguise:
        risk += disguise[0]
        notes.append(disguise[1])

    # 1) Double-extension trick
    if DOUBLE_EXT_RE.search(name):
        risk += 50
        notes.append("RED: Double extension! (e.g. file.pdf.exe) - a classic trick to hide an executable as a document.")

    # 2) Real type does not match the extension
    if expected_exts is not None and ext not in expected_exts:
        risk += 40
        notes.append(f"RED: Real type '{real_type}' does not match the visible extension '{ext}' - the file is disguised as something else!")

    # 3) Executable by nature
    if ext in EXECUTABLE_EXTS:
        risk += 20
        notes.append("YELLOW: This is an executable/script file by nature - only run it if you fully trust its source.")

    # 4) High entropy
    found, sample = extract_suspicious(path)
    ent = shannon_entropy(sample)
    if ent > 7.2:
        risk += 15
        notes.append("YELLOW: Very high entropy - the content is tightly packed/encrypted, a common way to hide malicious payloads (it can also be normal for images and video).")

    # 5) Suspicious words
    if found:
        risk += min(30, 5 * len(found))
        notes.append(f"YELLOW: Suspicious words inside the file: {', '.join(found[:10])}")

    if risk >= 50:
        verdict = "RED: Likely dangerous - do NOT open or run this file. Check its hash on VirusTotal first, and delete it if you are not sure of its source."
    elif risk >= 20:
        verdict = "YELLOW: Needs caution - verify the source and check the hash on VirusTotal before opening."
    else:
        verdict = "GREEN: No visible danger signs in this first check - but this is not an absolute guarantee; static analysis cannot see everything."

    return {
        "name": name,
        "ext": ext,
        "size": size,
        "sha256": sha256,
        "md5": md5,
        "real_type": real_type,
        "entropy": ent,
        "suspicious_words": found,
        "risk": risk,
        "notes": notes,
        "verdict": verdict,
    }


def analyze(path: str) -> None:
    if not os.path.isfile(path):
        print(f"File not found: {path}")
        sys.exit(1)

    r = analyze_file(path)
    print("=" * 60)
    print(f"Analyzing: {r['name']}")
    print("=" * 60)
    print(f"Size: {r['size']:,} bytes ({r['size']/1024:.1f} KB)")
    print(f"SHA-256: {r['sha256']}")
    print(f"MD5:     {r['md5']}")
    print("-> Search the SHA-256 hash on virustotal.com to see what dozens of antivirus engines say about it.")
    print(f"\nReal type (from internal signature): {r['real_type']}")
    print(f"Visible extension: {r['ext'] or '(none)'}")
    print(f"Entropy: {r['entropy']:.2f} out of 8")
    if r["suspicious_words"]:
        print(f"Suspicious words found: {', '.join(r['suspicious_words'])}")
    else:
        print("Suspicious words: none of the known list was found.")

    print("\n--- First verdict ---")
    for n in r["notes"]:
        print(f"  {n}")
    print(f"\n{r['verdict']}")
    print("\nReminder: this tool never runs the file - the analysis is static and safe. The final word belongs to an up-to-date antivirus and a VirusTotal scan.")


IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
STATUS_RE = re.compile(r'"\s([1-5]\d{2})\b')
AUTH_FAIL_MARKERS = ("failed password", "authentication failure", "failed login",
                     "invalid user", "login failed", " 401 ", " 403 ")


def analyze_log(path: str, max_lines: int = 200_000) -> dict:
    """Summarize a server/auth log: failed logins, 5xx errors, top IPs.

    Pure logic, separated from printing. Reads at most max_lines lines so a
    huge log can never hang the tool.
    """
    total = 0
    auth_failures = 0
    server_errors = 0
    ip_counts = Counter()
    fail_ip_counts = Counter()
    truncated = False
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            total += 1
            if total > max_lines:
                truncated = True
                break
            low = line.lower()
            ips = IP_RE.findall(line)
            for ip in ips:
                ip_counts[ip] += 1
            if any(m in low for m in AUTH_FAIL_MARKERS):
                auth_failures += 1
                for ip in ips:
                    fail_ip_counts[ip] += 1
            m = STATUS_RE.search(line)
            if m and m.group(1).startswith("5"):
                server_errors += 1
    flags = []
    for ip, count in fail_ip_counts.most_common(3):
        if count >= 20:
            flags.append(f"{ip} caused {count} failed logins - possible brute-force / credential-stuffing source.")
    if server_errors >= 50:
        flags.append(f"{server_errors} server errors (5xx) - the service may be failing or under attack; check what changed.")
    return {
        "total_lines": min(total, max_lines),
        "truncated": truncated,
        "auth_failures": auth_failures,
        "server_errors": server_errors,
        "top_ips": ip_counts.most_common(5),
        "top_fail_ips": fail_ip_counts.most_common(5),
        "flags": flags,
    }


def analyze_log_cli(path: str) -> None:
    if not os.path.isfile(path):
        print(f"File not found: {path}")
        sys.exit(1)
    r = analyze_log(path)
    print("=" * 60)
    print(f"Log summary: {os.path.basename(path)}")
    print("=" * 60)
    print(f"Lines analyzed: {r['total_lines']:,}" + (" (truncated - log is larger)" if r["truncated"] else ""))
    print(f"Failed logins / auth failures: {r['auth_failures']:,}")
    print(f"Server errors (5xx): {r['server_errors']:,}")
    if r["top_ips"]:
        print("\nMost frequent IPs:")
        for ip, count in r["top_ips"]:
            print(f"  {ip}: {count:,}")
    if r["top_fail_ips"]:
        print("\nIPs behind failed logins:")
        for ip, count in r["top_fail_ips"]:
            print(f"  {ip}: {count:,}")
    if r["flags"]:
        print("\n--- Flags ---")
        for flag in r["flags"]:
            print(f"  YELLOW: {flag}")
    else:
        print("\nNo brute-force or error-storm patterns stood out in this summary.")
    print("\nReminder: a summary is a first look, not a full investigation - read the flagged lines in context before acting.")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--log":
        analyze_log_cli(sys.argv[2])
    elif len(sys.argv) == 2:
        analyze(sys.argv[1])
    else:
        print(__doc__)
        sys.exit(1)
