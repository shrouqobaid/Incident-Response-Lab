### 📅 Incident Timeline

| Time | Event Description | Evidence/Tool |
| :--- | :--- | :--- |
| 16:58:35 | **Initial Access & Payload Delivery**: Requested `application/gzip` file from the malicious domain `oceriesfornot.top`. | Splunk / Wireshark |
| 16:58:36 | **Successful Download**: Received `HTTP 200 OK` response, confirming the malicious payload download completion. | Splunk |
| 16:58:40 | **Execution**: Remcos RAT malware execution initiated on the victim host (Host: WIN-01). | Forensic Inference |
| 16:58:50 | **C2 Establishment**: First successful outbound connection established with the Command & Control server (IP: 188.166.154.118). | Splunk |
| 16:59:00 | **High-Frequency Beaconing**: Detected 502 repeated connection events within less than 2 minutes (Automated Heartbeat). | Splunk (Timechart) |
| 17:05:00 | **SOC Alert Triggered**: Security alert fired based on connection frequency and threshold violation. | SIEM Alert |
| 17:15:00 | **Investigation Initiated**: Analysis of the PCAP data started, and indicators were cross-referenced with VirusTotal. | Analyst Action |
| 17:25:00 | **IoC Confirmation**: Confirmed the domain `oceriesfornot.top` as an active and malicious C2 infrastructure. | Splunk Search |
| 17:40:00 | **Containment**: Isolated the compromised host `10.0.19.14` from the network and blocked the attacker's IP permanently. | Incident Response |

#  الجدول الزمني للحادثة (Incident Timeline)

بناءً على السجلات التي تم تحليلها في بيئة المعمل، تم ترتيب الأحداث وفقاً للتسلسل الهيكلي للاستجابة:

### 1. إجراء المستخدم (User Action)
* **الحدث:** قام المستخدم `ANONYMOUS` على الجهاز المصاب بتصفح الويب، مما أدى لاحقاً إلى إطلاق سلسلة الهجوم.

### 2. التنفيذ (Execution)
* **الحدث:** محاولة استكشاف أوامر أو تشغيل بيئة معينة على نظام التشغيل، حيث يظهر اسم المستخدم `ANONYMOUS` مما يشير إلى محاولة استكشاف شبكة (Enumeration).

### 3. نشاط الشبكة (Network Activity)
* **التوقيت:** بدءاً من تمام الساعة **16:58** بالتوقيت المسجل.
* **الحدث:** تم رصد اتصال مشبوه من جهاز الضحية ذو العنوان `10.0.19.14` متوجهاً إلى النطاق الخارجي الخبيث `otectagain.top` ومحاولة تحميل الـ Payload.
* **عنوان خادم التحكم (C2 IP):** `188.166.154.118`

### 4. الرصد والكشف (Detection)
* **الحدث:** تم رصد نمط الاتصال المتكرر وعالي الكثافة. تكرر الاتصال بإجمالي **502 حدثاً** حسب سجلات Splunk.
* **مؤشر الخطر:** هذا التكرار الكثيف والمستمر يؤكد سلوك الـ **Beaconing** والاتصال التلقائي المستمر مع الـ C2 المشبوه.

### 5. الاستجابة (Response)
* **الحدث:** تفعيل خطة الاستجابة الفورية بناءً على هذه المعطيات الرقمية الثابتة في السجلات (عزل وتحليل).
