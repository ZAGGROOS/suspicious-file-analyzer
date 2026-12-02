# 🛡️ Suspicious File Analyzer — محلل الملفات المشبوهة

> **Suspicious File Analyzer** is a free, defensive Python static-analysis tool that inspects a suspicious file *without ever running it*: SHA-256/MD5 hashes, real file type vs. extension mismatch, double-extension tricks, Shannon entropy, and suspicious embedded strings — with a plain-language risk verdict. No dependencies.

**Topics:** `malware-analysis` `static-analysis` `cybersecurity` `python` `infosec` `security-tools` `file-analysis`

أداة **تحليل ساكن (Static Analysis)** دفاعية: تفحص أي ملف مريب **من دون تشغيله إطلاقاً**،
وتطلع لك تقريراً بسيطاً يساعدك تقرر: أفتحه ولا أحذفه؟

## ماذا تفحص؟

| الفحص | ماذا يكشف |
|---|---|
| بصمات SHA-256 / MD5 | تطابق الملف مع ملفات معروفة — ابحث بالبصمة في VirusTotal |
| النوع الحقيقي من التوقيع الداخلي | ملف اسمه `photo.jpg` وهو في الحقيقة برنامج EXE متنكر |
| الامتداد المزدوج | خدعة `invoice.pdf.exe` الشهيرة |
| العشوائية (Entropy) | محتوى مشفر/مضغوط بإحكام قد يخفي حمولة خبيثة |
| كلمات مريبة | أوامر نظام وروابط وأدوات تحميل مخبأة داخل الملف |

## التشغيل

تحتاج Python 3 فقط — من دون أي مكتبات خارجية.

```bash
python3 file_analyzer.py /path/to/suspicious-file
```

## مثال على الحكم

- 🔴 **خطر محتمل:** لا تفتحه — افحص بصمته أولاً أو احذفه
- 🟡 **يحتاج حذراً:** تحقق من المصدر ومن VirusTotal قبل الفتح
- 🟢 **لا علامات ظاهرة:** الفحص الأولي نظيف، لكنه ليس ضماناً مطلقاً

## قواعد ذهبية مع أي ملف غريب

1. لا تشغّل ملفاً تنفيذياً وصل إليك من مصدر لا تثق به — مهما كان اسمه مغرياً
2. الامتداد الظاهر يكذب كثيراً؛ النوع الحقيقي يُعرف من داخل الملف
3. بصمة SHA-256 هي «اسم الملف الحقيقي» — ابحث بها قبل أي قرار
4. شكّك في الملفات المضغوطة بكلمة سر وصلتك في نفس الرسالة — أسلوب شائع لتخطي الفحص

## تنبيه

أداة تعليمية دفاعية للتحليل الأولي، وليست بديلاً عن برنامج حماية محدّث.
الأداة لا تنفّذ الملف ولا تعدّله — تقرأه فقط.

## الرخصة

MIT — استخدمها وعدّلها وانشرها بحرية مع ذكر المصدر.
