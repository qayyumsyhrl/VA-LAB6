# Vulnerability Analysis – Task: File Analysis (Scanning Result)

**Subject:** Vulnerability Analysis (IKB21004 & IKB21403)<br>
**Name:**MUHAMMAD QAYYUM BIN MOHD SYAHRIL<br>
**Student ID:** 52215226074<br>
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

**Result:** the FTP data transfer contains a URL: `https://tinyurl.com/yr5zprz4`

**Flag:** `EXMACHINAAVA` ("Ex Machina Ava")

### Method
- ICMP traffic is normal ping traffic (no hidden data).
- TCP streams on ports 4444, 8888, 9999, 10000–10112 contain decoy chat messages ("Hello", "How are you?", "Are you a robot?", "Did you ever play tic-tac-toe?", …).
- An FTP session to `171.64.20.62:21` is the important part:
- The decoy chat about tic-tac-toe was the hint for the cipher type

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

**Step 3 – Open the URL (leads to a Google Doc "Club Tux" containing a symbol cipher):**

![Google Doc with tic-tac-toe cipher](images/q2-flag.png)

**Step 4 – Decode the cipher.** The symbols are a Tic-Tac-Toe (Pigpen variant) cipher, hinted at by the tic-tac-toe decoy chat in the capture. Decoded with dCode's Tic-Tac-Toe tool:

![Decoded with dCode.fr](images/q2-decoded.png)

**Decoded message:** `EXMACHINAAVA` → "Ex Machina Ava"

---

## Question 3 – Nmap Output Interpretation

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
| 21 (vsftpd 2.3.4) |
