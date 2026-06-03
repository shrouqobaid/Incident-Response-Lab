

### MITRE ATT&CK Mapping

To align this investigation with industry standards, the observed attacker behaviors have been mapped to the MITRE ATT&CK enterprise matrix. This helps security teams understand the adversary's tactics and improve defensive controls.

| Tactic | Technique ID | Technique Name | Activity Context & Evidence |
| :--- | :--- | :--- | :--- |
| **Execution** | `T1059.001` | PowerShell | The adversary utilizes PowerShell command-line interfaces to execute malicious scripts, handle payload delivery, or establish initial access behavior on Windows hosts. |
| **Command and Control** | `T1071.004` | Application Layer Protocol: DNS | The compromised host initiated suspicious DNS queries to non-standard Top-Level Domains (TLDs) such as `.top` to resolve the C2 infrastructure. |
| **Command and Control** | `T1071.001` | Application Layer Protocol: Web Protocols | Establishing a persistent communication channel via standard HTTP/TCP traffic to exchange commands with the C2 server (`188.166.154.118`). |
| **Discovery** | `T1087` | Account Discovery | The malware attempts to identify system or domain accounts (such as hunting for `ANONYMOUS LOGON` or local privileges) to map the victim's environment. |

---

### Adversary Behavior Analysis

1. **Execution via PowerShell (T1059.001):**
   While direct plaintext commands might be obfuscated within the initial execution flow, Remcos RAT heavily relies on PowerShell to download compressed payloads (`GZIP`) and execute them directly into memory to bypass traditional antivirus signatures.

2. **C2 Infrastructure Communication (T1071):**
   The core of the attack relies on standard web and DNS protocols to blend in with legitimate network traffic. The critical indicator of this technique in our lab was the extreme high-frequency beaconing pattern (**502 connection events** in under 2 minutes), which is a textbook example of automated malware calling home.

3. **Discovery & Reconnaissance (T1087):**
   Once execution is successful, the RAT gathers local system telemetry, including user account privileges and active network connections, to prepare for potential lateral movement or privilege escalation.
