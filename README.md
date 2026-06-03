<<<<<<< HEAD
# Incident-Response-Lab
=======

# 🛡️ مختبر التحقيق الجنائي الرقمي والاستجابة للحوادث- Incident Response lab

### نظرة عامة على المشروع
يقدم هذا المشروع توثيقاً شاملاً ومحاكاة كاملة لرحلة الاستجابة لحادثة أمنية (Incident Response) والبحث عن التهديدات (Threat Hunting) المتعلقة بالبرمجية الخبيثة **Remcos RAT**. يربط المشروع بين التحقيق الجنائي الرقمي للشبكات باستخدام **Wireshark**، وبين تحليل السجلات وبناء لوحات التحكم وهندسة الكشف باستخدام نظام **Splunk SIEM**.

---

### سلامة الأدلة الرقمية (Evidence Integrity)
* لضمان نزاهة التحقيق وعدم التلاعب بالملفات أثناء التحليل، تم استخراج البصمة الرقمية (Hash) للملف المضغوط الخاص بالأدلة:
    * **اسم ملف الأدلة:** `2022-03-21-traffic-analysis-exercise.pcap.zip`
    * **نوع الملف:** Packet Capture (PCAP)
    * **قيمة الـ SHA-256 Hash:** `de4037e31d52e937a01784dd9a718d7ee0935f3`

![التحقق من الهاش الرقمي للأدلة](screenshots/pcap-zip-hash-verification.png)


---

### المرحلة 1: التنبيه الأمني الأولي (Initial Alert)
بدأ التحقيق بناءً على تنبيه عالي الخطورة تم استلامه في مركز العمليات الأمنية (SOC):
* **اسم التنبيه (Alert Name):** Suspicious Outbound Connection
* **مستوى الخطورة (Severity):** High
* **الجهاز المصاب (Source Host):** WIN-01
* **وقت الرصد (Detection Time):** 09:15 AM

---

### المرحلة 2: التحليل الفني والبحث عن التهديدات

#### أولاً: تحليل الشبكة (Wireshark Analysis)
1. **إنشاء الاتصال (Connection Establishment):** تم رصد عملية المصافحة الثلاثية (TCP Three-Way Handshake) بين الجهاز الداخلي والخادم الخبيث الخارجي.
![عملية المصافحة الثلاثية TCP](screenshots/Wireshark%20Analysis/tcp-handshake.png)

2. **طلب الملف الخبيث (HTTP GET Request):** كشف تحليل الحزم عن قيام الجهاز بإرسال طلب GET مشبوه لتحميل حزمة خبيثة.
![طلب تحميل الملف الخبيث HTTP GET](screenshots/Wireshark%20Analysis/http-get-request.png)

3. **تأكيد تحميل الحمولة (Payload Delivery):** تؤكد الحزمة رقم #498 وصول الملف بنجاح واستلام استجابة HTTP 200 OK لملف مضغوط تنفيذي (application/gzip).
![تأكيد تحميل الملف بنجاح 200 OK](screenshots/Wireshark%20Analysis/payload-delivery-200ok.png)


#### ثانياً: تحليل السجلات وهندسة الكشف (Splunk SIEM)
1. **رفع البيانات الأساسية:** تم رفع سجلات الشبكة (إجمالي 502 حدثاً) والتأكد من اكتمالها داخل الفهرس المخصص.
![إجمالي السجلات المرفوعة في Splunk](screenshots/Splunk%20Investigation/ingested-events-count.png)

2. **تحليل النمط الزمني للاتصال (Beaconing):** من خلال تجميع البيانات زمنياً، تم اكتشاف اتصال عالي الكثافة ومتكرر بشكل مؤتمت مع العنوان الخارجي 188.166.154.118.
![التحليل الزمني للاتصال الكثيف Timechart](screenshots/Splunk%20Investigation/events-timechart-analysis.png)

3. **البحث عن النطاقات الخبيثة:** تم بناء استعلامات للبحث عن النطاقات المعروفة المرتبطة بالبنية التحتية لـ Remcos RAT مثل otectagain.top.
![البحث عن النطاقات الخبيثة في Splunk](screenshots/Splunk%20Investigation/malicious-domains-search.png)

---

### استعلامات الكشف وهندسة التنبيهات (Splunk SPL)
#### قاعدة كشف الاتصال المؤتمت المتكرر (Threshold-Based Alert)
تم بناء قاعدة كشف ذكية تقوم بإطلاق تنبيه فوراً إذا تجاوزت الاتصالات الخارجية أكثر من 10 اتصالات في الدقيقة الواحدة من نفس الجهاز، حيث نجحت القاعدة في عزل 499 اتصالاً تمت في دقيقة واحدة:
```splunk
index="cyber_logs" "188.166.154.118" 
| bucket _time span=1m 
| stats count as connection_count by _time 
| where connection_count > 10
```

---

###  مطابقة الهجوم مع إطار MITRE ATT&CK 
To align this investigation with industry standards, the observed attacker behaviors have been mapped to the MITRE ATT&CK framework:

| Tactic | Technique ID | Technique Name | Activity Context & Evidence |
| :--- | :--- | :--- | :--- |
| **Execution** | `T1059.001` | PowerShell | The adversary utilizes PowerShell command-line interfaces to execute malicious scripts, handle payload delivery, or establish initial access behavior on Windows hosts. |
| **Command and Control** | `T1071.004` | Application Layer Protocol: DNS | The compromised host initiated suspicious DNS queries to non-standard Top-Level Domains (TLDs) such as `.top` to resolve the C2 infrastructure. |
| **Command and Control** | `T1071.001` | Application Layer Protocol: Web Protocols | Establishing a persistent communication channel via standard HTTP/TCP traffic to exchange commands with the C2 server (`188.166.154.118`). |
| **Discovery** | `T1087` | Account Discovery | The malware attempts to identify system or domain accounts (such as hunting for `ANONYMOUS LOGON` or local privileges) to map the victim's environment. |


--- 

### خطة الاستجابة والإجراءات الاحترازية (Response Actions)
الاحتواء (Containment): عزل جهاز WIN-01 فوراً عن الشبكة لمنع أي تحركات جانبية (Lateral Movement) للمهاجم، وحظر العنوان 188.166.154.118 على مستوى جدار الحماية (Firewall).

الاستئصال (Eradication): حذف البرمجية الخبيثة وتنظيف سجلات النظام، وإجبار المستخدم على إعادة تعيين كلمات المرور (Reset Credentials).

التعافي (Recovery): استعادة النظام من نسخة احتياطية سليمة، وتكثيف المراقبة الأمنية على الجهاز لمدة 72 ساعة للتأكد من زوال الأثر.
 

 

### الدروس المستفادة (Lessons Learned)
أظهر هذا التحقيق الأهمية البالغة لـ "الرؤية الشاملة للشبكة" (Network Visibility)، والدور الحاسم الذي يلعبه المحقق الأمني في البحث الاستباقي عن التهديدات (Threat Hunting). إن الكشف المبكر عن سلوكيات الاتصال المؤتمت (C2 Beaconing) يسهم في إحباط الهجمات قبل تشفير البيانات أو تسريبها.

---

###  الهيكل التنظيمي للمشروع (Interactive Directory)

> [!TIP]
> جميع المجلدات أدناه تحتوي على توثيق تفصيلي لكل مرحلة. يمكنك النقر على اسم المجلد للانتقال مباشرة.

| القسم | الوصف التقني |
| :--- | :--- |
| 📄 **[README.md](README.md)** | التقرير الرئيسي الشامل للمشروع (الذي تشاهده الآن). |
| 🖼️ **[screenshots/](screenshots/)** | لقطات الشاشة الموثقة للتحقيق كاملة. |
| 📦 **[pcap/](pcap/)** | ملفات الأدلة الرقمية والتحقق من الهاش الرقمي لـ Remcos RAT. |
| 📑 **[IOC-Report/](IOC-Report/)** | تقرير مؤشرات الاختراق المستخرجة (IPs, Domains, Hashes). |
| ⏳ **[Incident-Timeline/](Incident-Timeline/)** | الجدول الزمني للهجوم (من رصد التنبيه الأول وحتى الاستجابة). |
| 🗺️ **[MITRE-Mapping/](MITRE-Mapping/)** | مطابقة أنشطة المهاجم مع تكتيكات مصفوفة MITRE ATT&CK. |
| 🔍 **[Detection-Opportunities/](Detection-Opportunities/)** | استعلامات الكشف المتقدمة (SPL) وفرص تحسين الدفاعات. |
| 🛡️ **[Response-Actions/](Response-Actions/)** | إجراءات الاستجابة الفورية (عزل الجهاز المصاب واستئصال التهديد). |
| 🎓 **[Lessons-Learned/](Lessons-Learned/)** | الدروس المستفادة والتوصيات الأمنية لحماية البيئة الرقمية مستقبلاً. |
