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


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(1)
    analyze(sys.argv[1])
