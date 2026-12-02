#!/usr/bin/env python3
"""
Suspicious File Analyzer — محلل الملفات المشبوهة
أداة تحليل دفاعي (Static Analysis): تفحص الملف من دون تشغيله إطلاقاً.

ماذا تفعل؟
  - تحسب بصمات الملف (SHA-256 / MD5) لمقارنتها بقواعد الفيروسات
  - تكشف نوع الملف الحقيقي من توقيعه الداخلي وتقارنه بامتداده
    (ملف اسمه photo.jpg وهو في الحقيقة برنامج تنفيذي = علامة خطر كلاسيكية)
  - تقيس العشوائية (Entropy): المحتوى المشفر/المضغوط بإحكام قد يخفي حمولة
  - تبحث عن كلمات مريبة داخل الملف (أوامر نظام، روابط، أدوات تحميل...)
  - تطلع حكماً أولياً: نظيف ظاهرياً / يحتاج حذراً / خطر محتمل

الاستخدام:
  python3 file_analyzer.py <مسار-الملف>
"""
import hashlib
import math
import os
import re
import sys
from collections import Counter

# توقيعات الأنواع الشائعة: (البايتات الأولى, الاسم, الامتدادات المتوقعة)
SIGNATURES = [
    (b"MZ", "برنامج تنفيذي Windows (EXE/DLL)", {".exe", ".dll", ".scr", ".com"}),
    (b"\x7fELF", "برنامج تنفيذي Linux (ELF)", {""}),
    (b"%PDF", "مستند PDF", {".pdf"}),
    (b"PK\x03\x04", "أرشيف ZIP (أو APK/JAR/Office جديد)", {".zip", ".apk", ".jar", ".docx", ".xlsx", ".pptx"}),
    (b"\xff\xd8\xff", "صورة JPEG", {".jpg", ".jpeg"}),
    (b"\x89PNG", "صورة PNG", {".png"}),
    (b"GIF8", "صورة GIF", {".gif"}),
    (b"\xd0\xcf\x11\xe0", "مستند Office قديم (قد يحتوي ماكرو)", {".doc", ".xls", ".ppt", ".msi"}),
    (b"Rar!", "أرشيف RAR", {".rar"}),
    (b"\x1f\x8b", "أرشيف GZIP", {".gz", ".tgz"}),
]

SUSPICIOUS_WORDS = [
    "powershell", "cmd.exe", "rundll32", "certutil", "bitsadmin",
    "invoke-expression", "downloadstring", "frombase64string",
    "vba", "autoopen", "shell(", "wscript", "cscript",
    "http://", "https://", ".onion", "base64",
]

EXECUTABLE_EXTS = {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar", ".msi", ".apk"}
# خدعة الامتداد المزدوج: ملف يبدو مستنداً وهو تنفيذي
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
    return "غير معروف من التوقيع", None


def extract_suspicious(path: str, limit_bytes: int = 5 * 1024 * 1024):
    with open(path, "rb") as f:
        data = f.read(limit_bytes)
    text = data.decode("latin-1", errors="ignore").lower()
    found = sorted({w for w in SUSPICIOUS_WORDS if w in text})
    return found, data


def analyze(path: str) -> None:
    if not os.path.isfile(path):
        print(f"الملف غير موجود: {path}")
        sys.exit(1)

    name = os.path.basename(path)
    ext = os.path.splitext(name)[1].lower()
    size = os.path.getsize(path)
    risk = 0
    notes = []

    print("=" * 60)
    print(f"فحص: {name}")
    print("=" * 60)
    print(f"الحجم: {size:,} بايت ({size/1024:.1f} كيلوبايت)")

    sha256, md5 = file_hashes(path)
    print(f"SHA-256: {sha256}")
    print(f"MD5:     {md5}")
    print("↑ ابحث ببصمة SHA-256 في virustotal.com لترى رأي عشرات برامج الحماية فيه.")

    real_type, expected_exts = detect_type(path)
    print(f"\nالنوع الحقيقي (من التوقيع الداخلي): {real_type}")
    print(f"الامتداد الظاهر: {ext or '(بدون امتداد)'}")

    # 1) خدعة الامتداد المزدوج
    if DOUBLE_EXT_RE.search(name):
        risk += 50
        notes.append("🔴 امتداد مزدوج! (مثل file.pdf.exe) — خدعة كلاسيكية لإخفاء برنامج تنفيذي في صورة مستند.")

    # 2) اختلاف النوع الحقيقي عن الامتداد
    if expected_exts is not None and ext not in expected_exts:
        risk += 40
        notes.append(f"🔴 النوع الحقيقي «{real_type}» لا يطابق الامتداد الظاهر «{ext}» — الملف متنكر في هيئة أخرى!")

    # 3) ملف تنفيذي أصلاً
    if ext in EXECUTABLE_EXTS:
        risk += 20
        notes.append("🟡 الملف تنفيذي/سكربت بطبيعته — لا تشغّله إلا إذا كنت واثقاً تماماً من مصدره.")

    # 4) العشوائية العالية
    found, sample = extract_suspicious(path)
    ent = shannon_entropy(sample)
    print(f"العشوائية (Entropy): {ent:.2f} من 8")
    if ent > 7.2:
        risk += 15
        notes.append("🟡 عشوائية عالية جداً — المحتوى مضغوط/مشفر بإحكام، وهو أسلوب شائع لإخفاء حمولات خبيثة (وقد يكون طبيعياً في الصور والفيديو).")

    # 5) كلمات مريبة
    if found:
        risk += min(30, 5 * len(found))
        notes.append(f"🟡 كلمات مريبة داخل الملف: {', '.join(found[:10])}")
        print(f"كلمات مريبة وُجدت: {', '.join(found)}")
    else:
        print("كلمات مريبة: لم يُعثر على شيء من القائمة المعروفة.")

    print("\n--- الحكم الأولي ---")
    if notes:
        for n in notes:
            print(f"  {n}")
    if risk >= 50:
        verdict = "🔴 خطر محتمل — لا تفتح هذا الملف ولا تشغّله. افحص بصمته في VirusTotal أولاً، واحذفه إن لم تكن متأكداً من مصدره."
    elif risk >= 20:
        verdict = "🟡 يحتاج حذراً — تحقق من المصدر وافحص البصمة في VirusTotal قبل أي فتح."
    else:
        verdict = "🟢 لا توجد علامات خطر ظاهرة في هذا الفحص الأولي — لكن هذا ليس ضماناً مطلقاً؛ الفحص الساكن لا يرى كل شيء."
    print(f"\n{verdict}")
    print("\nتذكير: هذه الأداة لا تشغّل الملف أبداً — التحليل ساكن وآمن. الحكم نهائياً يكون لبرنامج حماية محدّث ولفحص VirusTotal.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(1)
    analyze(sys.argv[1])
