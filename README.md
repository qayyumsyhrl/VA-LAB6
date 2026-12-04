# Vulnerability Analysis – Task: File Analysis (Scanning Result)

**Subject:** Vulnerability Analysis (IKB21004 & IKB21403)<br>
**Name:** Your Name<br>
**Student ID:** Your ID<br>
**Class:** L01-B02<br>
**Files analysed:** `packet1.pcap`, `packet2.pcap`, `Network_Scan.nessus`

---

## Table of Contents
1. [Question 1 – packet1.pcap](#question-1--packet1pcap)
2. [Question 2 – packet2.pcap](#question-2--packet2pcap)
3. [Question 3 – Nmap Output Interpretation](#question-3--nmap-output-interpretation)
4. [Question 4 – OS Fingerprinting (TTL)](#question-4--os-fingerprinting-ttl)
5. [Question 5 – Nessus Analysis (Ghostcat)](#question-5--nessus-analysis-ghostcat)

---

## Question 1 – packet1.pcap

**Flag:** `SUCTF2023{ai_is_cool}`

### Method
- The capture contains ICMP echo request/reply traffic between `172.24.20.31` and `171.64.20.62`.
- All normal packets are 98 bytes long and carry the standard ping payload.
- Frame 37 is an ICMP echo reply that is only 70 bytes long and carries a different payload: `U1VDVEYyMDIze2FpX2lzX2Nvb2x9`.
- This is Base64. Decoding it reveals the flag.

**Wireshark filter:** `frame.len != 98`

**Step 1 – Filter for the odd packet (frame 37):**

![Filtered packet list showing frame 37](images/q1-filter.png)

**Step 2 – Base64 payload inside packet 37:**

![Packet 37 payload in hex](images/q1-payload.png)

**Step 3 – Decode the payload:**

```powershell
[System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String("U1VDVEYyMDIze2FpX2lzX2Nvb2x9"))
```

(Linux/Mac equivalent: `echo U1VDVEYyMDIze2FpX2lzX2Nvb2x9 | base64 -d`)

![Decoded flag](images/q1-decoded.png)

---

## Question 2 – packet2.pcap

**Flag:** `EXMACHINAAVA` ("Ex Machina Ava")

### Method
- ICMP traffic is normal ping traffic (no hidden data).
- TCP streams on ports 4444, 8888, 9999, 10000–10112 contain decoy chat messages ("Hello", "How are you?", "Are you a robot?", "Did you ever play tic-tac-toe?", …). The tic-tac-toe chat was the hint for the cipher type.
- An FTP session to `171.64.20.62:21` is the important part:

| Step | Command / Response |
|---|---|
| Login | `USER anonymous` / `PASS` (blank) → `230 Login OK` |
| Passive mode | `PASV` → `227 Entering Passive Mode (171,64,20,62,147,65)` |
| Download | `RETR global_thermonuclear_war.gamerules.txt` |
| Data (frame 216) | `https://tinyurl.com/yr5zprz4` |
| Done | `226 Transfer complete.` |

**Wireshark filter:** `ftp || ftp-data`

**Step 1 – Filter FTP traffic:**

![FTP traffic filtered in Wireshark](images/q2-ftp-filter.png)

**Step 2 – Follow the TCP stream (right-click frame 216 → Follow → TCP Stream):**

![FTP data stream containing the URL](images/q2-ftp-stream.png)

**Step 3 – Open the URL.** It leads to a Google Doc ("Club Tux") containing a row of symbols:

![Google Doc with tic-tac-toe cipher](images/tic-tac-toe.png)

**Step 4 – Decode the cipher.** The symbols are a Tic-Tac-Toe cipher (a Pigpen variant). Decoded with dCode's Tic-Tac-Toe tool:

![Decoded with dCode](images/q2-decoded.png)

**Decoded message:** `EXMACHINAAVA` → "Ex Machina Ava"

---

## Question 3 – Nmap Output Interpretation

![Nmap output from the task sheet](images/q3-nmap.png)

```
PORT     STATE SERVICE      VERSION
21/tcp   open  ftp          vsftpd 2.3.4
22/tcp   open  ssh          OpenSSH 5.3p1
80/tcp   open  http         Apache 2.2.8
139/tcp  open  netbios-ssn
445/tcp  open  microsoft-ds Windows 7 Professional 7601 Service Pack 1
```

### 1. What can an attacker do with each port?

| Port | Attacker capability |
|---|---|
| 21 (vsftpd 2.3.4) | Anonymous login attempts, brute force, sniffing cleartext credentials, exploiting the known backdoor for a shell |
| 22 (OpenSSH 5.3p1) | Brute force / password spraying, username enumeration, credential or key reuse |
| 80 (Apache 2.2.8) | Web app attacks (SQLi, XSS, file upload), directory discovery, known Apache flaws, server fingerprinting |
| 139 (NetBIOS) | Enumerate shares, users and hostnames, null sessions, capture/relay NTLM hashes |
| 445 (SMB, Win 7 SP1) | Share enumeration, credential brute force, remote code execution via SMB flaws |

### 2. Likely vulnerabilities based on version

| Service | Likely vulnerability |
|---|---|
| vsftpd 2.3.4 | Backdoored release – **CVE-2011-2523**. A username ending in `:)` opens a root shell on port 6200 |
| OpenSSH 5.3p1 | Very old / end-of-life; user enumeration, weak brute-force protection (e.g. CVE-2015-5600), outdated crypto |
| Apache 2.2.8 | End-of-life with many CVEs, e.g. Range-header DoS (CVE-2011-3192) |
| Windows 7 SP1 (SMB) | **MS17-010 / EternalBlue – CVE-2017-0144** if unpatched (unauthenticated RCE); SMBv1 exposure |
| NetBIOS / SMB | Null sessions, NTLM relay, information disclosure |

### 3. Highest risk

**Port 445 (SMB).** EternalBlue gives unauthenticated remote code execution as `SYSTEM` with no credentials. It is wormable and was used by WannaCry. vsftpd 2.3.4 is a close second because it is a trivial root shell, but SMB has greater lateral-movement potential.

### 4. Attack path

1. **Recon:** Nmap with version detection and NSE vulnerability scripts.
2. **Initial access:** vsftpd backdoor (root on the Linux host) and/or EternalBlue (SYSTEM on the Windows host).
3. **Credential harvesting:** `/etc/shadow`, SAM, LSASS.
4. **Lateral movement:** reuse credentials over SSH and SMB.
5. **Persistence and impact:** backdoors, data exfiltration, ransomware.

> Note: the service list mixes Linux and Windows banners, which is unusual for a single host. It may be multiple hosts or a lab exercise.

### 5. Remediation

- Replace vsftpd with a current version or use SFTP/FTPS; disable anonymous FTP.
- Upgrade OpenSSH; use key-only authentication, disable root login, add rate limiting/fail2ban, restrict by IP.
- Upgrade Apache to a supported 2.4.x release; harden it (WAF, hide version banner, disable unused modules).
- Apply MS17-010 and all patches, or migrate off Windows 7 (end-of-life); disable SMBv1.
- Block ports 139/445 at the perimeter; use host firewalls and network segmentation.
- Close unneeded ports and run regular vulnerability scans.

---

## Question 4 – OS Fingerprinting (TTL)

Default initial TTL values: **Linux/Unix = 64**, **Windows = 128**, **Cisco/network devices = 255**.

### Image 1

![Image 1 – TTL 64](images/q4-image1.png)

**Answer:** **Linux / Unix**

The ping replies show `ttl=64`, which is the default initial TTL for Linux and Unix systems. The prompt `[sk@ostechnix ~]$` and the `ping -c5` option (Linux-style count flag) support this.

### Image 2

![Image 2 – TTL 255](images/q4-image2.png)

**Answer:** **Cisco IOS router / network device**

The Wireshark capture (ICMP from `10.1.4.100` to `10.1.4.4`) shows `Time to live: 255`, the default for Cisco routers and switches. The window title "CLIENT FastEthernet0/0 to SW1" and the DSCP CS6 marking also point to Cisco network equipment. (Solaris also uses 255, but the context makes a Cisco device the better answer.)

### Image 3

![Image 3 – TTL 128](images/q4-image3.png)

**Answer:** **Windows**

The replies from `192.168.122.239` show `ttl=128`, which is the default initial TTL for Windows systems.

### Summary

| Image | Observed TTL | Operating system |
|---|---|---|
| 1 | 64 | Linux / Unix |
| 2 | 255 | Cisco IOS router / network device |
| 3 | 128 | Windows |


---

## Question 5 – Nessus Analysis (Ghostcat)

**Finding:** Apache Tomcat AJP Connector Request Injection (Ghostcat)
**Plugin ID:** 134862 | **Severity:** High | **Host:** `192.168.232.139`

**Nessus scan result showing the Ghostcat finding:**

![Ghostcat finding in Nessus](images/q5-ghostcat.png)

| # | Question | Answer |
|---|---|---|
| 1 | Affected port | **8009/tcp** |
| 2 | Affected protocol | **AJP (Apache JServ Protocol, `ajp13`)** over TCP |
| 3 | CVSS score | **CVSS v3.0: 9.8 (Critical)** – `CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`<br>CVSS v2: 7.5 (`AV:N/AC:L/Au:N/C:P/I:P/A:P`)<br>VPR: 9.6 |
| 4 | Related exploit? | **Yes.** Nessus reports exploits available and exploited the issue itself. Public PoCs exist (Exploit-DB "Apache Tomcat – AJP 'Ghostcat' File Read/Inclusion"; Metasploit `auxiliary/admin/http/tomcat_ghostcat`). |
| 5 | CVE | **CVE-2020-1938** (Tomcat Ghostcat); also listed: **CVE-2020-1745** (same flaw in Undertow) |

**Vulnerability details (CVSS, CVE, exploit info):**

![Ghostcat details](images/q5-details.png)

### Description
A file read/inclusion flaw in the AJP connector lets a remote, unauthenticated attacker read web application files (e.g. `WEB-INF/web.xml`). If the server permits file uploads, the attacker can upload malicious JSP code disguised as another file type and achieve remote code execution.

### Solution
- Upgrade Tomcat to **7.0.100, 8.5.51, 9.0.31** or later.
- Alternatively, disable the AJP connector, or require a secret (`secretRequired`) and bind it to localhost.

---

## Tools Used
- Wireshark (pcap analysis)
- PowerShell / Base64 decoding
- dCode (Tic-Tac-Toe cipher decoder)
- Nessus (`.nessus` report)
- Nmap output interpretation
