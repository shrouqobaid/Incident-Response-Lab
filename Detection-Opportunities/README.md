


#  فرص الكشف المبكر والبحث عن التهديدات

###  إجابات أسئلة التحقيق (Investigation Core Answers)
* **من بدأ الاتصال؟** جهاز الضحية الداخلي ذو العنوان `10.0.19.14`.
* **متى بدأ؟** في تمام الساعة **16:58**.
* **كم مرة تكرر؟** تكرر **502 مرة**، وهو دليل قطعي على الأتمتة.
* **هل يوجد C2؟** نعم، تم تأكيده بشكل قاطع عبر سلوك الـ Beaconing المتجه للـ IP والـ Domain المذكورين.

### 🛠️ أفكار هندسة الكشف المستقبلي (Detection Ideas)
1. **مراقبة حسابات النظام الاستثنائية:** بناء تنبيه أمني فور قيام حسابات مثل `ANONYMOUS` بنشاطات شبكية خارجية أو محاولات فحص واستكشاف (Enumeration).
2. **كشف الاتصال المتكرر (Beaconing Detection):** إعداد قاعدة كشف تبحث عن تكرار النبضات الشبكية (Traffic Spikes) التي تتجاوز السلوك البشري الطبيعي للـ HTTP/DNS خلال فترة زمنية قصيرة.
3. **تصفية ومراقبة استعلامات الـ DNS المشبوهة:** تغذية الـ SIEM بالقوائم السوداء لنطاقات الـ TLD الرخيصة أو المشبوهة مثل `.top` التي تكثر البرمجيات الخبيثة من استخدامها.


### Detection Opportunities & SIEM Queries

This folder contains pro-active detection logic and engineered Splunk Search Processing Language (SPL) queries designed to detect behavior patterns associated with Remcos RAT and similar Command and Control (C2) operations in real-time.

---

### 1. PowerShell Encoded Command Execution
* **Detection Idea:** Identifies any attempt to execute obfuscated or Base64 encoded PowerShell scripts, which adversaries commonly use to hide execution arguments.
* **Log Source:** Windows Event Logs (Security Event ID 4688 or Sysmon Event ID 1)
* **SPL Query:**
```sql
index=windows_logs (process_name="powershell.exe" OR process="*powershell.exe") 
(CommandLine="* -e *" OR CommandLine="* -enc *" OR CommandLine="* -encodedc*" OR CommandLine="* -encodedcommand*")
| table _time, host, user, CommandLine
```

---



### 2. Suspicious TLD DNS Queries
Detection Idea: Monitors and alerts on high volumes of DNS lookup requests pointing to suspicious or non-standard Top-Level Domains (TLDs) like .top or .xyz, often used by malware infrastructures.

Log Source: DNS Server Logs / Network Resolution Traffic

SPL Query:

```
index=dns_logs (query="*.top" OR query="*.xyz")
| stats count as query_count by src_ip, query
| where query_count > 10
| sort - query_count
```

---

### 3. High-Frequency C2 Beaconing (Time-Delta Analysis)
Detection Idea: Detects automated "heartbeat" connections by measuring the statistical regularity (low variance) in the time gaps between persistent outbound connections to the same external destination.

Log Source: Network Firewall Logs / Web Proxy Logs

SPL Query:
```
index=network_logs 
| streamstats window=2 current=f last(_time) as last_time by src_ip, dest_ip 
| eval gap = _time - last_time 
| stats avg(gap) as avg_gap, var(gap) as var_gap, count as connection_count by src_ip, dest_ip 
| where var_gap < 2 AND connection_count > 100
```

---

### 4. Anomalous Repeated Outbound Traffic
Detection Idea: Flags an endpoint when it triggers a sudden, massive spike of connection attempts to a single external IP address within a tight time window, indicating a massive threshold violation.

Log Source: Perimeter Firewall Logs (action=allowed)

SPL Query:
```
index=firewall_logs action=allowed 
| bucket _time span=1m 
| stats count as connection_per_minute by src_ip, dest_ip 
| where connection_per_minute > 100
```

---


### 5. Threat Intelligence IoC Matching
Detection Idea: Automates the correlation of incoming web proxy and network traffic against a dynamic threat intelligence lookup table containing known malicious domains.

Log Source: Web Proxy Logs / HTTP Traffic

SPL Query:
```
index=proxy_logs 
[ | inputlookup malicious_domains.csv | fields domain ]
| table _time, src_ip, domain, url, action
```

