### Indicators of Compromise (IOC) Report
# 📑 تقرير مؤشرات الاختراق (Indicators of Compromise Report)

تم استخراج وتوثيق مؤشرات الاختراق التالية كأدلة قطعية أثناء فحص ترافيك الشبكة وسجلات Splunk:

| IOC Type | IOC Value | Description / Context | Action Required |
| :--- | :--- | :--- | :--- |
| **IP Address** | `188.166.154.118` | Command & Control (C2) server hosting the malicious infrastructure. | **Block Immediately** on Firewall, Proxy, and Perimeter gateways. |
| **Domain** | `oceriesfornot.top` | Malicious domain used for payload delivery and C2 beaconing communication. | **Block & Monitor** on internal DNS servers and Web Filters. |
| **Domain** | `otectagain.top` | Secondary backup domain associated with the same malicious infrastructure traffic. | **Block & Monitor** on internal DNS servers. |
| **URL Path** | `/` (Root GET Request) | Direct HTTP path queried by the victim host to download the payload. | **Deploy NIDS Signatures** (e.g., Snort/Suricata) to detect matching HTTP traffic. |
| **File Type** | `application/gzip` | The compressed malicious payload file transferred to the victim, size **393 KB**. | **Scan Endpoints** for unrecognized GZIP files in system temp directories. |
