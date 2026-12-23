# Firmware security report: TP-Link TL-WR840N

- **Risk score:** 87/100 (grade F)
- **Procurement verdict:** reject
- **SHA-256:** `256c7c8e274bb30278354e415db69bb9d000a2a123b1be5d4999aa4e60268ad6`
- **Scanned:** 2026-12-22 15:56, FirmScope 1.0.0

| Critical | High | Medium | Low | Info |
|---|---|---|---|---|
| 2 | 9 | 14 | 4 | 0 |

## Findings

### [CRITICAL] Password of 'admin' is '1234'

- Where: `03-squashfs/etc/passwd.bak` line 1
- CWE-798, OWASP I1 (Weak, guessable, or hardcoded passwords), ETSI EN 303 645 5.1, confidence confirmed
- Why it matters: The hash is identical on every device with this firmware, and the password is in a short public word list.
- Fix: Remove the static account. Set a unique password per device, stored as a salted yescrypt or bcrypt hash.

```
admin:$1$$iC.dUsGpxNNJGeOm1dFio/:0:0:root:/:/bin/sh
```

### [CRITICAL] Portable UPnP SDK 1.3.1: 18 known vulnerabilities

- Where: `03-squashfs/usr/bin/wscd`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence medium
- Why it matters: Public vulnerabilities, often with public exploits, exist for this version.
- Fix: Update to a maintained version, and track components with an SBOM.

```
CVE-2012-5958  CVSS 10.0  EPSS 83.2%  Stack-based buffer overflow in the unique_service_name function in ssdp/ssdp_server.c in the SSDP parser in th
CVE-2012-5959  CVSS 10.0  EPSS 50.2%  Stack-based buffer overflow in the unique_service_name function in ssdp/ssdp_server.c in the SSDP parser in th
CVE-2012-5961  CVSS 10.0  EPSS 36.9%  Stack-based buffer overflow in the unique_service_name function in ssdp/ssdp_server.c in the SSDP parser in th
CVE-2012-5962  CVSS 10.0  EPSS 36.9%  Stack-based buffer overflow in the unique_service_name function in ssdp/ssdp_server.c in the SSDP parser in th
CVE-2012-5963  CVSS 10.0  EPSS 36.9%  Stack-based buffer overflow in the unique_service_name function in ssdp/ssdp_server.c in the SSDP parser in th
CVE-2012-5965  CVSS 10.0  EPSS 36.9%  Stack-based buffer overflow in the unique_service_name function in ssdp/ssdp_server.c in the SSDP parser in th
CVE-2016-6255  CVSS 7.5  EPSS 27.0%  Portable UPnP SDK (aka libupnp) before 1.6.21 allows remote attackers to write to arbitrary files in the webro
CVE-2012-5964  CVSS 10.0  EPSS 24.5%  Stack-based buffer overflow in the unique_service_name function in ssdp/ssdp_server.c in the SSDP parser in th
CVE-2012-
```

### [HIGH] Serial console opens a shell without login

- Where: `03-squashfs/etc/inittab` line 2
- CWE-306, OWASP I10 (Lack of physical hardening), ETSI EN 303 645 5.6, confidence confirmed
- Why it matters: Anyone with physical access to the UART pins gets a root shell.
- Fix: Remove the console entry from inittab in production builds, or require a login.

```
ttyS1::respawn:/bin/sh
```

### [HIGH] 7 of 7 components are outdated

- Where: `03-squashfs/bin/busybox`
- CWE-1104, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence high
- Why it matters: These versions are older than the oldest release that a new product should ship, so fixes are missing.
- Fix: Move to a supported release and plan regular updates.

```
BusyBox 1.19.2  (03-squashfs/bin/busybox)
Dropbear SSH 2012.55  (03-squashfs/usr/bin/dropbearmulti)
Linux kernel 2.6.36  (01-kernel/kernel.bin)
Portable UPnP SDK 1.3.1  (03-squashfs/usr/bin/wscd)
Portable UPnP SDK 1.6.19  (03-squashfs/lib/libupnp.so)
PPP daemon 2.4.5  (03-squashfs/usr/sbin/pppd)
U-Boot 1.1.3  ((raw image))
```

### [HIGH] U-Boot 1.1.3: 37 known vulnerabilities

- Where: `(raw image)`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence medium
- Why it matters: Public vulnerabilities, often with public exploits, exist for this version.
- Fix: Update to a maintained version, and track components with an SBOM.

```
CVE-2018-18439  CVSS 9.8  EPSS 2.0%  DENX U-Boot through 2018.09-rc1 has a remotely exploitable buffer overflow via a malicious TFTP server because
CVE-2019-14192  CVSS 9.8  EPSS 2.8%  An issue was discovered in Das U-Boot through 2019.07. There is an unbounded memcpy when parsing a UDP packet 
CVE-2019-14193  CVSS 9.8  EPSS 2.5%  An issue was discovered in Das U-Boot through 2019.07. There is an unbounded memcpy with an unvalidated length
CVE-2019-14194  CVSS 9.8  EPSS 2.5%  An issue was discovered in Das U-Boot through 2019.07. There is an unbounded memcpy with a failed length check
CVE-2019-14195  CVSS 9.8  EPSS 2.6%  An issue was discovered in Das U-Boot through 2019.07. There is an unbounded memcpy with unvalidated length at
CVE-2019-14196  CVSS 9.8  EPSS 2.2%  An issue was discovered in Das U-Boot through 2019.07. There is an unbounded memcpy with a failed length check
CVE-2019-14198  CVSS 9.8  EPSS 2.5%  An issue was discovered in Das U-Boot through 2019.07. There is an unbounded memcpy with a failed length check
CVE-2019-14199  CVSS 9.8  EPSS 2.5%  An issue was discovered in Das U-Boot through 2019.07. There is an unbounded memcpy when parsing a UDP packet 
CVE-2019-14200  
```

### [HIGH] Linux kernel 2.6.36: 3980 known vulnerabilities

- Where: `01-kernel/kernel.bin`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence medium
- Why it matters: Public vulnerabilities, often with public exploits, exist for this version.
- Fix: Update to a maintained version, and track components with an SBOM.

```
CVE-2013-6282  CVSS 8.8  EPSS 39.7%  KEV  The (1) get_user and (2) put_user API functions in the Linux kernel before 3.5.5 on the v6k and v7 ARM platfor
CVE-2013-2094  CVSS 8.4  EPSS 0.0%  KEV  The perf_swevent_init function in kernel/events/core.c in the Linux kernel before 3.8.9 uses an incorrect inte
CVE-2021-22555  CVSS 8.3  EPSS 0.0%  KEV  A heap out-of-bounds write affecting Linux since v2.6.19-rc1 was discovered in net/netfilter/x_tables.c. This 
CVE-2013-2596  CVSS 7.8  EPSS 0.0%  KEV  Integer overflow in the fb_mmap function in drivers/video/fbmem.c in the Linux kernel before 3.8.9, as used in
CVE-2014-3153  CVSS 7.8  EPSS 0.0%  KEV  The futex_requeue function in kernel/futex.c in the Linux kernel through 3.14.5 does not ensure that calls hav
CVE-2017-1000253  CVSS 7.8  EPSS 0.0%  KEV  Linux distributions that have not patched their long-term kernels with https://git.kernel.org/linus/a87938b2e2
CVE-2018-14634  CVSS 7.8  EPSS 0.0%  KEV  An integer overflow flaw was found in the Linux kernel's create_elf_tables() function. An unprivileged local u
CVE-2022-0492  CVSS 7.8  EPSS 0.0%  KEV  A vulnerability was found in the Linux kernel’s cgroup_release_agent_write in the kernel/
```

### [HIGH] BusyBox 1.19.2: 23 known vulnerabilities

- Where: `03-squashfs/bin/busybox`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence medium
- Why it matters: Public vulnerabilities, often with public exploits, exist for this version.
- Fix: Update to a maintained version, and track components with an SBOM.

```
CVE-2018-1000517  CVSS 9.8  EPSS 32.3%  BusyBox project BusyBox wget version prior to commit 8e2174e9bd836e53c8b9c6e00d1bc6e2a718686e contains a Buffe
CVE-2016-2148  CVSS 9.8  EPSS 27.1%  Heap-based buffer overflow in the DHCP client (udhcpc) in BusyBox before 1.25.0 allows remote attackers to hav
CVE-2022-48174  CVSS 9.8  EPSS 3.2%  There is a stack overflow vulnerability in ash.c:6030 in busybox before 1.35. In the environment of Internet o
CVE-2017-16544  CVSS 8.8  EPSS 6.1%  In the add_match function in libbb/lineedit.c in BusyBox through 1.27.2, the tab autocomplete feature of the s
CVE-2022-28391  CVSS 8.8  EPSS 3.5%  BusyBox through 1.35.0 allows remote attackers to execute arbitrary code if netstat is used to print a DNS PTR
CVE-2018-1000500  CVSS 8.1  EPSS 2.5%  Busybox contains a Missing SSL certificate validation vulnerability in The "busybox wget" applet that can resu
CVE-2016-6301  CVSS 7.5  EPSS 9.1%  The recv_and_process_client_pkt function in networking/ntpd.c in busybox allows remote attackers to cause a de
CVE-2016-2147  CVSS 7.5  EPSS 8.0%  Integer overflow in the DHCP client (udhcpc) in BusyBox before 1.25.0 allows remote attackers to cause a denia
CVE-2011-5325
```

### [HIGH] Portable UPnP SDK 1.6.19: 10 known vulnerabilities

- Where: `03-squashfs/lib/libupnp.so`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence medium
- Why it matters: Public vulnerabilities, often with public exploits, exist for this version.
- Fix: Update to a maintained version, and track components with an SBOM.

```
CVE-2016-6255  CVSS 7.5  EPSS 27.0%  Portable UPnP SDK (aka libupnp) before 1.6.21 allows remote attackers to write to arbitrary files in the webro
CVE-2016-8863  CVSS 9.8  EPSS 8.6%  Heap-based buffer overflow in the create_url_list function in gena/gena_device.c in Portable UPnP SDK (aka lib
CVE-2021-29462  CVSS 7.6  EPSS 0.6%  The Portable SDK for UPnP Devices is an SDK for development of UPnP device and control point applications. The
CVE-2020-13848  CVSS 7.5  EPSS 3.6%  Portable UPnP SDK (aka libupnp) 1.12.1 and earlier allows remote attackers to cause a denial of service (crash
CVE-2021-28302  CVSS 7.5  EPSS 1.2%  A stack overflow in pupnp before version 1.14.5 can cause the denial of service through the Parser_parseDocume
CVE-2026-57486  CVSS 7.5  EPSS 0.4%  pupnp is an SDK for development of UPnP device and control point applications. Prior to 2.0.2, ixmlNode_compar
CVE-2026-57487  CVSS 7.5  EPSS 0.4%  pupnp is an SDK for development of UPnP device and control point applications. Prior to 2.0.2, Transfer-Encodi
CVE-2026-77630  CVSS 7.5  EPSS 0.3%  pupnp is an SDK for development of UPnP device and control point applications. Prior to 22.0.4, parse_hostport
CVE-2026-57488  C
```

### [HIGH] Dropbear SSH 2012.55: 15 known vulnerabilities

- Where: `03-squashfs/usr/bin/dropbearmulti`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence medium
- Why it matters: Public vulnerabilities, often with public exploits, exist for this version.
- Fix: Update to a maintained version, and track components with an SBOM.

```
CVE-2023-48795  CVSS 5.9  EPSS 94.2%  The SSH transport protocol with certain OpenSSH extensions, found in OpenSSH before 9.6 and other products, al
CVE-2016-3116  CVSS 6.4  EPSS 19.8%  CRLF injection vulnerability in Dropbear SSH before 2016.72 allows remote authenticated users to bypass intend
CVE-2016-7406  CVSS 9.8  EPSS 10.5%  Format string vulnerability in Dropbear SSH before 2016.74 allows remote attackers to execute arbitrary code v
CVE-2016-7407  CVSS 9.8  EPSS 6.0%  The dropbearconvert command in Dropbear SSH before 2016.74 allows attackers to execute arbitrary code via a cr
CVE-2016-7408  CVSS 8.8  EPSS 4.3%  The dbclient in Dropbear SSH before 2016.74 allows remote attackers to execute arbitrary code via a crafted (1
CVE-2017-9078  CVSS 8.8  EPSS 5.5%  The server in Dropbear before 2017.75 might allow post-authentication root remote code execution because of a 
CVE-2020-36254  CVSS 8.1  EPSS 1.9%  scp.c in Dropbear before 2020.79 mishandles the filename of . or an empty filename, a related issue to CVE-201
CVE-2021-36369  CVSS 7.5  EPSS 2.0%  An issue was discovered in Dropbear through 2020.81. Due to a non-RFC-compliant check of the available authent
CVE-2016-7409  CVS
```

### [HIGH] PPP daemon 2.4.5: 5 known vulnerabilities

- Where: `03-squashfs/usr/sbin/pppd`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence medium
- Why it matters: Public vulnerabilities, often with public exploits, exist for this version.
- Fix: Update to a maintained version, and track components with an SBOM.

```
CVE-2020-8597  CVSS 9.8  EPSS 19.9%  eap.c in pppd in ppp 2.4.2 through 2.4.8 has an rhostname buffer overflow in the eap_request and eap_response 
CVE-2018-11574  CVSS 9.8  EPSS 1.9%  Improper input validation together with an integer overflow in the EAP-TLS protocol implementation in PPPD may
CVE-2014-3158  CVSS 7.5  EPSS 3.5%  Integer overflow in the getword function in options.c in pppd in Paul's PPP Package (ppp) before 2.4.7 allows 
CVE-2015-3310  CVSS 4.3  EPSS 5.4%  Buffer overflow in the rc_mksid function in plugins/radius/util.c in Paul's PPP Package (ppp) 2.4.6 and earlie
CVE-2022-4603  CVSS 4.3  EPSS 1.1%  A vulnerability classified as problematic has been found in ppp. Affected is the function dumpppp of the file 
```

### [HIGH] cos: shell commands built from variable data in 3 functions

- Where: `03-squashfs/usr/bin/cos`
- CWE-78, OWASP I3 (Insecure ecosystem interfaces), ETSI EN 303 645 5.13, confidence medium
- Why it matters: Ghidra shows a call whose argument is not a constant. Whether an attacker controls it needs a manual check.
- Fix: Trace the argument back to its source, then validate or bound it.

```
FUN_00401c30, 00401e08: system(): the command is a variable
FUN_0040c244, 0040c2c4: system(): the command is a stack buffer
FUN_0040c244, 0040c31c: system(): the command is a stack buffer
FUN_0040c244, 0040c370: system(): the command is a stack buffer
FUN_00409b5c, 0040a214: system(): the command is a stack buffer
FUN_00409b5c, 0040a318: system(): the command is a stack buffer
```

### [MEDIUM] 36 of 36 network programs lack exploit protections

- Where: `03-squashfs/usr/bin/cos`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.6, confidence confirmed
- Why it matters: Without NX, stack canaries, PIE and RELRO, a memory bug is much easier to turn into code execution.
- Fix: Build with -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now,-z,noexecstack.

```
03-squashfs/usr/bin/cos: missing NX, CANARY, PIE, RELRO
03-squashfs/usr/bin/httpd: missing NX, CANARY, PIE, RELRO
03-squashfs/usr/bin/tddp: missing NX, CANARY, PIE, RELRO
03-squashfs/usr/bin/upnpd: missing NX, CANARY, PIE, RELRO
03-squashfs/usr/bin/ated_tp: missing NX, CANARY, PIE, RELRO
03-squashfs/usr/bin/xtables-multi: missing NX, CANARY, PIE, RELRO
03-squashfs/usr/sbin/bpalogin: missing NX, CANARY, PIE, RELRO
03-squashfs/usr/sbin/xl2tpd: missing NX, CANARY, PIE, RELRO
03-squashfs/usr/bin/tdpd: missing NX, CANARY, PIE, RELRO
03-squashfs/usr/bin/tmpd: missing NX, CANARY, PIE, RELRO
03-squashfs/usr/bin/wscd: missing NX, CANARY, PIE, RELRO
03-squashfs/usr/bin/ipping: missing NX, CANARY, PIE, RELRO
03-squashfs/usr/bin/cmxdns: missing NX, CANARY, PIE, RELRO
03-squashfs/usr/bin/traceroute: missing NX, CANARY, PIE, RELRO
03-squashfs/usr/bin/dyndns: missing NX, CANARY, PIE, RELRO
03-squashfs/usr/bin/pwdog: missing NX, CANARY, PIE, RELRO
03-squashfs/usr/bin/rt2860apd: missing NX, CANARY, PIE, RELRO
03-squashfs/usr/sbin/radvd: missing NX, CANARY, PIE, RELRO
03-squashfs/sbin/switch: missing NX, CANARY, PIE, RELRO
03-squashfs/usr/bin/noipdns: missing NX, CANARY, PIE, RELRO
03-squashfs/usr/b
```

### [MEDIUM] 1 world-writable files

- Where: `03-squashfs/usr/sbin/bpalogin`
- CWE-732, OWASP I9 (Insecure default settings), ETSI EN 303 645 5.6, confidence high
- Why it matters: Any process can change these files, which helps an attacker to stay on the device.
- Fix: Remove write permission for others and mount the root file system read-only.

```
03-squashfs/usr/sbin/bpalogin
```

### [MEDIUM] ated\_tp: unsafe C functions on network data

- Where: `03-squashfs/usr/bin/ated_tp`
- CWE-676, OWASP I3 (Insecure ecosystem interfaces), ETSI EN 303 645 5.13, confidence medium
- Why it matters: strcpy, sprintf and system on network input are the usual source of buffer overflows and command injection.
- Fix: Replace them with bounded functions and use execve with an argument list instead of system.

```
Imports: popen, sscanf, system
Reasons: 3 unsafe functions; handles network data; missing NX, canary, PIE, RELRO; network input and shell commands in one program
```

### [MEDIUM] cos: unsafe C functions on network data

- Where: `03-squashfs/usr/bin/cos`
- CWE-676, OWASP I3 (Insecure ecosystem interfaces), ETSI EN 303 645 5.13, confidence medium
- Why it matters: strcpy, sprintf and system on network input are the usual source of buffer overflows and command injection.
- Fix: Replace them with bounded functions and use execve with an argument list instead of system.

```
Imports: sprintf, sscanf, strcat, strcpy, system, util_execSystem
Reasons: 6 unsafe functions; handles network data; missing NX, canary, PIE, RELRO; network input and shell commands in one program
```

### [MEDIUM] httpd: unsafe C functions on network data

- Where: `03-squashfs/usr/bin/httpd`
- CWE-676, OWASP I3 (Insecure ecosystem interfaces), ETSI EN 303 645 5.13, confidence medium
- Why it matters: strcpy, sprintf and system on network input are the usual source of buffer overflows and command injection.
- Fix: Replace them with bounded functions and use execve with an argument list instead of system.

```
Imports: fscanf, popen, sprintf, sscanf, strcat, strcpy
Reasons: 6 unsafe functions; handles network data; missing NX, canary, PIE, RELRO; network input and shell commands in one program
```

### [MEDIUM] tddp: unsafe C functions on network data

- Where: `03-squashfs/usr/bin/tddp`
- CWE-676, OWASP I3 (Insecure ecosystem interfaces), ETSI EN 303 645 5.13, confidence medium
- Why it matters: strcpy, sprintf and system on network input are the usual source of buffer overflows and command injection.
- Fix: Replace them with bounded functions and use execve with an argument list instead of system.

```
Imports: execve, fscanf, sprintf, sscanf, strcat, strcpy, system, vsprintf
Reasons: 8 unsafe functions; handles network data; missing NX, canary, PIE, RELRO; network input and shell commands in one program
```

### [MEDIUM] upnpd: unsafe C functions on network data

- Where: `03-squashfs/usr/bin/upnpd`
- CWE-676, OWASP I3 (Insecure ecosystem interfaces), ETSI EN 303 645 5.13, confidence medium
- Why it matters: strcpy, sprintf and system on network input are the usual source of buffer overflows and command injection.
- Fix: Replace them with bounded functions and use execve with an argument list instead of system.

```
Imports: fscanf, sprintf, strcpy, system
Reasons: 4 unsafe functions; handles network data; missing NX, canary, PIE, RELRO; network input and shell commands in one program
```

### [MEDIUM] Stored password '91258045'

- Where: `04-config/device-config.xml` line 213
- CWE-1392, OWASP I1 (Weak, guessable, or hardcoded passwords), ETSI EN 303 645 5.1, confidence medium
- Why it matters: A default password that is the same on every device is the most common way IoT devices are taken over.
- Fix: Generate a unique default per device, or force the user to choose a password during setup.

```
04-config/device-config.xml:213  <DevicePassword val=91258045 />
04-config/device-config.xml:354  <DevicePassword val=91258045 />
04-config/device-config.xml:345  <X_TP_PreSharedKey val=91258045 />
04-config/device-config.xml:1144  <X_TP_PreSharedKey val=91258045 />
```

### [MEDIUM] cos: variable data copied into stack buffers in 10 functions

- Where: `03-squashfs/usr/bin/cos`
- CWE-78, OWASP I3 (Insecure ecosystem interfaces), ETSI EN 303 645 5.13, confidence medium
- Why it matters: Ghidra shows a call whose argument is not a constant. Whether an attacker controls it needs a manual check.
- Fix: Trace the argument back to its source, then validate or bound it.

```
FUN_004094b0, 00409678: sprintf(): unbounded %s in '/proc/%s/cmdline' into a stack buffer
FUN_004094b0, 00409910: strcpy(): unbounded copy from a stack buffer
FUN_00401a70, 00401b50: sscanf(): unbounded %s in '%s
' into a stack buffer
FUN_00406ca8, 00406eb4: strcpy(): unbounded copy from a variable into a stack buffer
FUN_00406ca8, 0040702c: strcat(): unbounded copy from a variable into a stack buffer
FUN_00406ca8, 00407168: strcpy(): unbounded copy from a variable into a stack buffer
FUN_0040c244, 0040c2ac: sprintf(): unbounded %s in 'umount %s%s' into a stack buffer
FUN_0040c244, 0040c2c4: system(): the command is a stack buffer
FUN_0040c244, 0040c304: sprintf(): unbounded %s in 'rm -rf %s%s' into a stack buffer
FUN_004078b8, 00407cd8: sprintf(): unbounded %s in '%s,%s' into a stack buffer
FUN_004078b8, 0040818c: sprintf(): unbounded %s in '%s,%s' into a stack buffer
FUN_004078b8, 004083e0: sprintf(): unbounded %s in '%s,%s' into a stack buffer
FUN_00409b5c, 0040a214: system(): the command is a stack buffer
FUN_00409b5c, 0040a230: strcpy(): unbounded copy from a stack buffer into a stack buffer
FUN_00409b5c, 0040a318: system(): the command is a stack buffer
FUN_0040fe04, 0040ffd0
```

### [MEDIUM] UPnP service can be started by the program cos

- Where: `03-squashfs/usr/bin/cos`
- CWE-319, OWASP I2 (Insecure network services), ETSI EN 303 645 5.6, confidence medium
- Why it matters: The service has no encryption or authentication and is reachable from the network.
- Fix: Disable it by default, or replace it with an encrypted alternative.

```
upnpd
```

### [MEDIUM] Web server httpd has no TLS support

- Where: `03-squashfs/usr/bin/httpd`
- CWE-319, OWASP I7 (Insecure data transfer and storage), ETSI EN 303 645 5.5, confidence medium
- Why it matters: Admin passwords and session cookies cross the network in clear text.
- Fix: Serve the admin interface over HTTPS with a per-device certificate.

```
Libraries: libcutil.so, libos.so, libcmm.so, libxml.so, libpthread.so.0, librt.so.0, libc.so.0
```

### [MEDIUM] Stored password 'admin'

- Where: `03-squashfs/web/help/RestoreDefaultCfgHelpRpm.htm` line 24
- CWE-1392, OWASP I1 (Weak, guessable, or hardcoded passwords), ETSI EN 303 645 5.1, confidence low
- Why it matters: A default password that is the same on every device is the most common way IoT devices are taken over.
- Fix: Generate a unique default per device, or force the user to choose a password during setup.

```
03-squashfs/web/help/RestoreDefaultCfgHelpRpm.htm:24  <script language="javascript" type="text/javascript">window.parent.$.transHelp(document.URL);document.getElementById("defaultUserName").innerHTML+=" - <B>"+(typeof default_user_name!="undefined"?defau
```

### [MEDIUM] Default Wi-Fi key or shared secret '12345678'

- Where: `03-squashfs/web/main/qsWl.htm` line 48
- CWE-312, OWASP I1 (Weak, guessable, or hardcoded passwords), ETSI EN 303 645 5.4, confidence low
- Why it matters: Default Wi-Fi keys and shared secrets are public knowledge once the firmware is unpacked.
- Fix: Leave the secret empty and make the feature unusable until the owner sets one.

```
03-squashfs/web/main/qsWl.htm:48  <script language="javascript" type="text/javascript">(function(){$.loadHelpFrame("WzdWlanHelpRpm.htm");if(!$.mainParam){return $.loadMain("qsStart.htm")}if(INCLUDE_LAN_WLAN_DUALBAND){$.addClass($.id("
03-squashfs/web/main/qsWl5G.htm:43  <script language="javascript" type="text/javascript">var wlanObj;(function(){$.loadHelpFrame("WzdWlanHelpRpm.htm");if(!$.mainParam){return $.loadMain("qsStart.htm")}if(!$.qm[$.curPage].__v){var wls=$.
03-squashfs/web/main/qsWlAP.htm:71  <script language="javascript" type="text/javascript">(function(){if(INCLUDE_MULTIMODE_ROUTER){$.loadHelpFrame("WzdWlanHelpRpm.htm")}else{$.loadHelpFrame("WzdWlanHelpRpm_AP.htm")}if(!$.mainParam){retur
03-squashfs/web/main/qsWlClient.htm:93  <script language="javascript" type="text/javascript">var wlanObj,wdsObj;(function(){$.loadHelpFrame("QsWlClientHelpRpm.htm");if(!$.mainParam){return $.loadMain("qsStart.htm")}if(!$.qm[$.curPage].__v){
03-squashfs/web/main/qsWlHotspot.htm:120  <script language="javascript" type="text/javascript">var wlanObj,wdsObj,lanIPv4Cfg,dhcpCfg,multimodeCfg;(function(){$.loadHelpFrame("QsWlClientHelpRpm.htm");if(!$.mainParam){return $.loadMain("qsStart
```

### [MEDIUM] 18 published vulnerabilities for TL-WR840N

- Where: ``
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence low
- Why it matters: Public advisories exist for this model. Check which versions each one affects.
- Fix: Install the newest vendor firmware, or replace the device if it is no longer supported.

```
CVE-2018-11714 (CVSS 9.8) An issue was discovered on TP-Link TL-WR840N v5 00000005 0.9.1 3.16 v0001.0 Build 170608 Rel.58696n and TL-WR841N v13 00000013 0.9.1 4.16 v0001.0 Build 170622 R
CVE-2020-36178 (CVSS 9.8) oal_ipt_addBridgeIsolationRules on TP-Link TL-WR840N 6_EU_0.9.1_4.16 devices allows OS command injection because a raw string entered from the web interface (an
CVE-2021-41653 (CVSS 9.8) The PING function on the TP-Link TL-WR840N EU v5 router with firmware through TL-WR840N(EU)_V5_171211 is vulnerable to remote code execution via a crafted paylo
CVE-2022-25060 (CVSS 9.8) TP-LINK TL-WR840N(ES)_V6.20_180709 was discovered to contain a command injection vulnerability via the component oal_startPing.
CVE-2022-25061 (CVSS 9.8) TP-LINK TL-WR840N(ES)_V6.20_180709 was discovered to contain a command injection vulnerability via the component oal_setIp6DefaultRoute.
CVE-2022-25064 (CVSS 9.8) TP-LINK TL-WR840N(ES)_V6.20_180709 was discovered to contain a remote code execution (RCE) vulnerability via the function oal_wan6_setIpAddr.
CVE-2019-15060 (CVSS 8.8) The traceroute function on the TP-Link TL-WR840N v4 router with firmware through 0.9.1 3.16 is vulnerable to remote code executi
```

### [LOW] Default Wi-Fi key or shared secret '@@123456789'

- Where: `04-config/device-config.xml` line 204
- CWE-312, OWASP I1 (Weak, guessable, or hardcoded passwords), ETSI EN 303 645 5.4, confidence medium
- Why it matters: Default Wi-Fi keys and shared secrets are public knowledge once the firmware is unpacked.
- Fix: Leave the secret empty and make the feature unusable until the owner sets one.

```
04-config/device-config.xml:204  <X_TP_PreSharedKey val=@@123456789 />
```

### [LOW] 48 remote addresses without encryption

- Where: `03-squashfs/web/help/ManageControlHelpRpm.htm`
- CWE-200, OWASP I6 (Insufficient privacy protection), ETSI EN 303 645 5.5, confidence medium
- Why it matters: Useful to learn which servers the device contacts.
- Fix: Document every remote endpoint and use HTTPS for all of them.

```
http://202.96.12.8:8080
http://ask.oray.com/help
http://dyn.com
http://dyn.com/dns
http://snowman.net/projects/ipt_recent/
http://tplinkap.net
http://tplinkap.net/
http://tplinkwifi.net
http://tplinkwifi.net/
http://ww2.tplinklogin.net
http://www.comexe.cn
http://www.iana.org/assignments/port-numbers
http://www.noip.com
http://www.oray.com
http://www.oray.com/passport/register.php
http://www.oray.net
http://www.tp-link.bg/Support/
http://www.tp-link.com
http://www.tp-link.com.br/Support/
http://www.tp-link.com.de/Support
http://www.tp-link.com.mx/Support/
http://www.tp-link.com/ar/Support/
http://www.tp-link.com/ca/Support/
http://www.tp-link.com/ch/Support/
http://www.tp-link.com/cz/Support/
http://www.tp-link.com/dk/Support/
http://www.tp-link.com/en/Support/
http://www.tp-link.com/es/Support/
http://www.tp-link.com/fi/Support/
http://www.tp-link.com/fr-ca/Support/
http://www.tp-link.com/fr/Support/
http://www.tp-link.com/it/Support/
http://www.tp-link.com/jp/Support/
http://www.tp-link.com/kr/Support/
http://www.tp-link.com/nl/Support/
http://www.tp-link.com/no/Support/
http://www.tp-link.com/phppage/router_sendMessage.php
http://www.tp-link.com/pl/Support/
http://www.tp-link.co
```

### [LOW] 1 development or backup files

- Where: `03-squashfs/etc/passwd.bak`
- CWE-489, OWASP I9 (Insecure default settings), ETSI EN 303 645 5.6, confidence medium
- Why it matters: Backups, debug tools and source control data give attackers information and tools.
- Fix: Strip development files in the release build.

```
03-squashfs/etc/passwd.bak
```

### [LOW] Uses DES encryption (weak)

- Where: `03-squashfs/usr/bin/tddp`
- CWE-506, OWASP I9 (Insecure default settings), ETSI EN 303 645 5.6, confidence medium
- Why it matters: The file matches a pattern seen in backdoors, malware or debug builds.
- Fix: Review the file by hand.

```
0xf9b: 'des_min_do'
```

## Components

| Component | Version | Known CVEs | Status |
|---|---|---|---|
| BusyBox | 1.19.2 | 23 | outdated |
| Dropbear SSH | 2012.55 | 15 | outdated |
| Linux kernel | 2.6.36 | 3980 | outdated |
| Portable UPnP SDK | 1.3.1 | 18 | outdated |
| Portable UPnP SDK | 1.6.19 | 10 | outdated |
| PPP daemon | 2.4.5 | 5 | outdated |
| U-Boot | 1.1.3 | 37 | outdated |
