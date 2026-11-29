<p align="center">
  <img src="assets/banner.png" alt="CyberSec-Arsenal-50" width="100%">
</p>

<h1 align="center">CyberSec-Arsenal-50</h1>

<p align="center">
  <b>50 hands-on cybersecurity projects in Python, from password checks to packet injection.</b><br>
  Built for students, beginners and anyone preparing a security portfolio.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white">
  <img src="https://img.shields.io/badge/Platform-Kali%20%7C%20Debian%20%7C%20Ubuntu-557C94?logo=linux&logoColor=white">
  <img src="https://img.shields.io/badge/Projects-50-success">
  <img src="https://img.shields.io/badge/Author-0x74shelby-black?logo=github">
</p>

---

## About

CyberSec-Arsenal-50 is a collection of 50 small, focused security tools and lab apps. Each one covers a single idea, such as hashing, entropy, port scanning, XSS, SQL injection, TOTP, IDS rules, WAF filtering or DNS spoofing. You can read each one in a single sitting, run it on your own machine, and change it to try your own ideas.

Every project folder has:

- the working script(s)
- a `README.md` that explains what the tool does, how it works, and how to run it
- a `requirements.txt` listing its dependencies (empty when it only needs the standard library)

`Project.pdf` lists the original topics and their difficulty levels.

## Quick Start

```bash
git clone https://github.com/0x74shelby/CyberSec-Arsenal-50.git
cd CyberSec-Arsenal-50
python3 -m venv venv && source venv/bin/activate
pip install -r requirements-all.txt
cd 01_Password_Strength_Checker
python3 password_checker.py
```

These need root: live packet capture (09, 21 ARP mode, 22 live mode, 37 live mode), changing a MAC address with `--apply` (23), and sending packets with `--send` (50). Everything else runs as a normal user. The web apps listen only on `127.0.0.1`.

## Projects

| # | Project | Area | Level | Main file |
|---|---|---|---|---|
| 01 | [Password Strength Checker](01_Password_Strength_Checker/README.md) | Authentication | Easy | `password_checker.py` |
| 02 | [Basic Keylogger (Educational)](02_Basic_Keylogger_Educational/README.md) | Malware & Threats | Easy | `keylogger_demo.py` |
| 03 | [Caesar Cipher Tool](03_Caesar_Cipher_Tool/README.md) | Cryptography | Easy | `caesar.py` |
| 04 | [File Encryption Tool](04_File_Encryption_Tool/README.md) | Cryptography | Easy | `file_encryptor.py` |
| 05 | [Simple Port Scanner](05_Simple_Port_Scanner/README.md) | Network Security | Easy | `port_scanner.py` |
| 06 | [URL Phishing Detector](06_URL_Phishing_Detector/README.md) | Web Security | Easy | `phishing_detector.py` |
| 07 | [Login System with Hashing](07_Login_System_with_Hashing/README.md) | Authentication | Easy | `login_system.py` |
| 08 | [IP Info Finder](08_IP_Info_Finder/README.md) | Network Security | Easy | `ip_info.py` |
| 09 | [Network Packet Sniffer (Basic)](09_Network_Packet_Sniffer_Basic/README.md) | Network Security | Easy | `packet_sniffer.py` |
| 10 | [Hash Generator Tool](10_Hash_Generator_Tool/README.md) | Cryptography | Easy | `hash_generator.py` |
| 11 | [Secure File Upload System](11_Secure_File_Upload_System/README.md) | Web Security | Easy | `app.py` |
| 12 | [SQL Injection Demo App](12_SQL_Injection_Demo_App/README.md) | Web Security | Easy | `app.py` |
| 13 | [XSS Attack Demo](13_XSS_Attack_Demo/README.md) | Web Security | Easy | `app.py` |
| 14 | [Password Cracker (Dictionary Attack)](14_Password_Cracker_Dictionary_Attack/README.md) | Authentication | Easy | `dictionary_attack.py` |
| 15 | [Log Analyzer Tool](15_Log_Analyzer_Tool/README.md) | Monitoring & Detection | Easy | `log_analyzer.py` |
| 16 | [Firewall Rule Simulator](16_Firewall_Rule_Simulator/README.md) | Network Security | Easy | `firewall_sim.py` |
| 17 | [Email Header Analyzer](17_Email_Header_Analyzer/README.md) | Malware & Threats | Easy | `email_header_analyzer.py` |
| 18 | [URL Scanner Tool](18_URL_Scanner_Tool/README.md) | Web Security | Easy | `url_scanner.py` |
| 19 | [File Integrity Checker](19_File_Integrity_Checker/README.md) | Monitoring & Detection | Easy | `integrity_checker.py` |
| 20 | [Secure Notes App](20_Secure_Notes_App/README.md) | Cryptography | Easy | `secure_notes.py` |
| 21 | [Network Scanner Tool](21_Network_Scanner_Tool/README.md) | Network Security | Easy | `network_scanner.py` |
| 22 | [Basic IDS (Intrusion Detection System)](22_Basic_IDS_Intrusion_Detection_System/README.md) | Monitoring & Detection | Easy | `basic_ids.py` |
| 23 | [MAC Address Changer Tool](23_MAC_Address_Changer_Tool/README.md) | Network Security | Easy | `mac_changer.py` |
| 24 | [Password Policy Checker](24_Password_Policy_Checker/README.md) | Authentication | Easy | `policy_checker.py` |
| 25 | [HTTPS vs HTTP Demo](25_HTTPS_vs_HTTP_Demo/README.md) | Network Security | Easy | `https_vs_http.py` |
| 26 | [Session Hijacking Demo](26_Session_Hijacking_Demo/README.md) | Web Security | Easy | `app.py` |
| 27 | [Secure Login with OTP](27_Secure_Login_with_OTP/README.md) | Authentication | Easy | `otp_login.py` |
| 28 | [DNS Lookup Tool](28_DNS_Lookup_Tool/README.md) | Network Security | Easy | `dns_lookup.py` |
| 29 | [VPN Simulation Demo](29_VPN_Simulation_Demo/README.md) | Cryptography | Easy | `vpn_simulation.py` |
| 30 | [Malware Signature Scanner](30_Malware_Signature_Scanner/README.md) | Malware & Threats | Easy | `signature_scanner.py` |
| 31 | [Vulnerability Scanner (Basic)](31_Vulnerability_Scanner_Basic/README.md) | Web Security | Medium | `vuln_scanner.py` |
| 32 | [Web App Security Testing Tool](32_Web_App_Security_Testing_Tool/README.md) | Web Security | Medium | `webapp_tester.py` |
| 33 | [Password Manager App](33_Password_Manager_App/README.md) | Cryptography | Medium | `password_manager.py` |
| 34 | [Brute Force Attack Simulator](34_Brute_Force_Attack_Simulator/README.md) | Authentication | Medium | `bruteforce_sim.py` |
| 35 | [Secure Chat Application](35_Secure_Chat_Application/README.md) | Cryptography | Medium | `secure_chat.py` |
| 36 | [Phishing Awareness Tool](36_Phishing_Awareness_Tool/README.md) | Malware & Threats | Medium | `phishing_awareness.py` |
| 37 | [Network Traffic Analyzer](37_Network_Traffic_Analyzer/README.md) | Monitoring & Detection | Medium | `traffic_analyzer.py` |
| 38 | [Web Application Firewall (Basic)](38_Web_Application_Firewall_Basic/README.md) | Web Security | Medium | `waf.py` |
| 39 | [Multi-Factor Authentication System](39_Multi_Factor_Authentication_System/README.md) | Authentication | Medium | `mfa_app.py` |
| 40 | [Secure API Authentication System](40_Secure_API_Authentication_System/README.md) | Authentication | Medium | `api_server.py` |
| 41 | [SIEM Log Dashboard](41_SIEM_Log_Dashboard/README.md) | Monitoring & Detection | Medium | `siem_dashboard.py` |
| 42 | [Threat Intelligence Dashboard](42_Threat_Intelligence_Dashboard/README.md) | Monitoring & Detection | Medium | `threat_intel_dashboard.py` |
| 43 | [Malware Behavior Analyzer](43_Malware_Behavior_Analyzer/README.md) | Malware & Threats | Medium | `malware_analyzer.py` |
| 44 | [File Upload Vulnerability Scanner](44_File_Upload_Vulnerability_Scanner/README.md) | Web Security | Medium | `upload_scanner.py` |
| 45 | [Secure File Sharing System](45_Secure_File_Sharing_System/README.md) | Cryptography | Medium | `share_server.py` |
| 46 | [Ransomware Simulation (Safe)](46_Ransomware_Simulation_Safe/README.md) | Malware & Threats | Medium | `ransomware_sim.py` |
| 47 | [Reverse Shell Demo (Controlled)](47_Reverse_Shell_Demo_Controlled/README.md) | Malware & Threats | Medium | `reverse_shell_demo.py` |
| 48 | [Secure Voting System](48_Secure_Voting_System/README.md) | Authentication | Medium | `voting_system.py` |
| 49 | [DNS Spoofing Simulation](49_DNS_Spoofing_Simulation/README.md) | Network Security | Medium | `dns_spoofing_sim.py` |
| 50 | [Packet Injection Demo](50_Packet_Injection_Demo/README.md) | Network Security | Medium | `packet_injection_demo.py` |

## Areas Covered

| Area | Projects |
|---|---|
| Cryptography | 03, 04, 10, 20, 29, 33, 35, 45 |
| Authentication | 01, 07, 14, 24, 27, 34, 39, 40, 48 |
| Network Security | 05, 08, 09, 16, 21, 23, 25, 28, 49, 50 |
| Web Security | 06, 11, 12, 13, 18, 26, 31, 32, 38, 44 |
| Monitoring & Detection | 15, 19, 22, 37, 41, 42 |
| Malware & Threats | 02, 17, 30, 36, 43, 46, 47 |

## Suggested Learning Path

1. **Basics:** 01, 03, 10, 07, 04. Hashing, encryption and password storage.
2. **Networking:** 05, 08, 28, 21, 09, 16. Ports, DNS, scanning and packets.
3. **Web:** 12, 13, 11, 26, 06, 18. The OWASP basics, first as an attacker and then as a defender.
4. **Detection:** 15, 19, 22, 37, 41, 42. Logs, integrity, IDS and SIEM.
5. **Advanced:** 31 to 50. Combine these skills into larger tools and simulations.

## Ideas to Extend

- Add a GUI (Tkinter or Flask) to a command-line tool
- Export results as JSON, CSV or HTML reports
- Connect detection tools to a real log source (syslog, Apache, auth.log)
- Write unit tests and set up GitHub Actions for a project
- Package a tool as a pip-installable CLI

## References & Learning Resources

**Standards & Frameworks**
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [NIST SP 800-63B: Digital Identity Guidelines](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [CWE Top 25](https://cwe.mitre.org/top25/)

**Practice Labs**
- [TryHackMe](https://tryhackme.com/)
- [Hack The Box](https://www.hackthebox.com/)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security)
- [OverTheWire Wargames](https://overthewire.org/wargames/)
- [picoCTF](https://picoctf.org/)
- [DVWA](https://github.com/digininja/DVWA) and [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/)

**Tools & Libraries Used**
- [Scapy](https://scapy.readthedocs.io/)
- [Flask](https://flask.palletsprojects.com/)
- [cryptography](https://cryptography.io/)
- [dnspython](https://www.dnspython.org/)
- [PyOTP](https://pyauth.github.io/pyotp/)
- [Requests](https://requests.readthedocs.io/)
- [Nmap Reference Guide](https://nmap.org/book/man.html)
- [Wireshark User Guide](https://www.wireshark.org/docs/wsug_html_chunked/)

**Books**
- *Black Hat Python* by Justin Seitz & Tim Arnold
- *The Web Application Hacker's Handbook* by Dafydd Stuttard & Marcus Pinto
- *Serious Cryptography* by Jean-Philippe Aumasson
- *The Practice of Network Security Monitoring* by Richard Bejtlich

## Disclaimer

These projects are for education and authorised testing only. Run the offensive demos (keylogger, brute force, reverse shell, DNS spoofing, packet injection, ransomware simulation) only in your own lab or on systems you have written permission to test. Unauthorised access, interception or scanning is illegal. The author is not responsible for misuse.

## Contributing

Issues and pull requests are welcome. If you build something on top of these projects, open an issue and share it.

## Author

**0x74shelby**
[![GitHub](https://img.shields.io/badge/GitHub-0x74shelby-181717?logo=github)](https://github.com/0x74shelby)

If this repo helped you learn something, give it a star.
