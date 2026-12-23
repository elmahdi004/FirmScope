# Firmware security report: camera firmware verified

- **Risk score:** 71/100 (grade D)
- **Procurement verdict:** reject
- **SHA-256:** `1d771c966bf6a6d9374f0e87162657cdfd43645ac43e5618333062ba24839c8c`
- **Scanned:** 2026-12-22 16:05, FirmScope 1.0.0

| Critical | High | Medium | Low | Info |
|---|---|---|---|---|
| 0 | 8 | 10 | 5 | 1 |

## Findings

### [HIGH] Hard-coded MD5-crypt hash for 'root'

- Where: `03-squashfs/etc/shadow` line 1
- CWE-798, OWASP I1 (Weak, guessable, or hardcoded passwords), ETSI EN 303 645 5.1, confidence confirmed
- Why it matters: Every device shares this hash, so cracking it once gives access to all of them.
- Fix: Do not ship account hashes in the image. Provision a unique password per device.

```
root:$1$abc123lk$QG3JmuRFzSVpv99ers92a/:0:0:99999:7:::
```

### [HIGH] Stored password 'admin'

- Where: `03-squashfs/etc/bak/reset/user.ini` line 11
- CWE-1392, OWASP I1 (Weak, guessable, or hardcoded passwords), ETSI EN 303 645 5.1, confidence high
- Why it matters: A default password that is the same on every device is the most common way IoT devices are taken over.
- Fix: Generate a unique default per device, or force the user to choose a password during setup.

```
03-squashfs/etc/bak/reset/user.ini:11  passwd=admin
```

### [HIGH] 4 of 5 components are outdated

- Where: `03-squashfs/bin/busybox`
- CWE-1104, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence high
- Why it matters: These versions are older than the oldest release that a new product should ship, so fixes are missing.
- Fix: Move to a supported release and plan regular updates.

```
BusyBox 1.30.1  (03-squashfs/bin/busybox)
Linux kernel 4.4.282  (02-kernel/kernel.bin)
U-Boot 2019.10  ((raw image))
uClibc-ng 1.0.28  (03-squashfs/lib/ld-uClibc-1.0.28.so)
```

### [HIGH] U-Boot 2019.10: 17 known vulnerabilities

- Where: `(raw image)`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence medium
- Why it matters: Public vulnerabilities, often with public exploits, exist for this version.
- Fix: Update to a maintained version, and track components with an SBOM.

```
CVE-2020-8432  CVSS 9.8  EPSS 3.1%  In Das U-Boot through 2020.01, a double free has been found in the cmd/gpt.c do_rename_gpt_parts() function. D
CVE-2022-30767  CVSS 9.8  EPSS 2.7%  nfs_lookup_reply in net/nfs.c in Das U-Boot through 2022.04 (and through 2022.07-rc2) has an unbounded memcpy 
CVE-2022-34835  CVSS 9.8  EPSS 2.3%  In Das U-Boot through 2022.07-rc5, an integer signedness error and resultant stack-based buffer overflow in th
CVE-2026-46728  CVSS 8.2  EPSS 0.2%  Das U-Boot before 2026.04 allows FIT (Flat Image Tree) signature verification bypass because hashed-nodes is o
CVE-2026-29009  CVSS 8.2  EPSS 0.5%  U-Boot before 2026.07-rc2 contains a buffer overflow vulnerability in nfs_readlink_reply() (net/nfs-common.c) 
CVE-2024-42040  CVSS 8.1  EPSS 0.6%  Buffer Overflow vulnerability in the net/bootp.c in DENEX U-Boot from its initial commit in 2002 (3861aa5) up 
CVE-2021-27097  CVSS 7.8  EPSS 1.1%  The boot loader in Das U-Boot before 2021.04-rc2 mishandles a modified FIT.
CVE-2021-27138  CVSS 7.8  EPSS 1.1%  The boot loader in Das U-Boot before 2021.04-rc2 mishandles use of unit addresses in a FIT.
CVE-2022-2347  CVSS 7.7  EPSS 0.6%  There exists an unchecked length fi
```

### [HIGH] Linux kernel 4.4.282: 4565 known vulnerabilities

- Where: `02-kernel/kernel.bin`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence medium
- Why it matters: Public vulnerabilities, often with public exploits, exist for this version.
- Fix: Update to a maintained version, and track components with an SBOM.

```
CVE-2022-0492  CVSS 7.8  EPSS 0.0%  KEV  A vulnerability was found in the Linux kernel’s cgroup_release_agent_write in the kernel/cgroup/cgroup-v1.c fu
CVE-2024-1086  CVSS 7.8  EPSS 0.0%  KEV  A use-after-free vulnerability in the Linux kernel's netfilter: nf_tables component can be exploited to achiev
CVE-2024-53104  CVSS 7.8  EPSS 0.0%  KEV  In the Linux kernel, the following vulnerability has been resolved:

media: uvcvideo: Skip parsing frames of t
CVE-2024-53197  CVSS 7.8  EPSS 0.0%  KEV  In the Linux kernel, the following vulnerability has been resolved:

ALSA: usb-audio: Fix potential out-of-bou
CVE-2025-38352  CVSS 7.8  EPSS 0.0%  KEV  In the Linux kernel, the following vulnerability has been resolved:

posix-cpu-timers: fix race between handle
CVE-2025-39964  CVSS 7.8  EPSS 0.0%  KEV  In the Linux kernel, the following vulnerability has been resolved:

crypto: af_alg - Disallow concurrent writ
CVE-2026-46300  CVSS 7.8  EPSS 0.0%  KEV  In the Linux kernel, the following vulnerability has been resolved:

net: skbuff: preserve shared-frag marker 
CVE-2024-53150  CVSS 7.1  EPSS 0.0%  KEV  In the Linux kernel, the following vulnerability has been resolved:

ALSA: usb-audio: Fix
```

### [HIGH] BusyBox 1.30.1: 16 known vulnerabilities

- Where: `03-squashfs/bin/busybox`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence medium
- Why it matters: Public vulnerabilities, often with public exploits, exist for this version.
- Fix: Update to a maintained version, and track components with an SBOM.

```
CVE-2022-48174  CVSS 9.8  EPSS 3.2%  There is a stack overflow vulnerability in ash.c:6030 in busybox before 1.35. In the environment of Internet o
CVE-2022-28391  CVSS 8.8  EPSS 3.5%  BusyBox through 1.35.0 allows remote attackers to execute arbitrary code if netstat is used to print a DNS PTR
CVE-2018-1000500  CVSS 8.1  EPSS 2.5%  Busybox contains a Missing SSL certificate validation vulnerability in The "busybox wget" applet that can resu
CVE-2023-39810  CVSS 7.8  EPSS 0.8%  An issue in the CPIO command of Busybox v1.33.2 allows attackers to execute a directory traversal.
CVE-2021-42378  CVSS 7.2  EPSS 2.8%  A use-after-free in Busybox's awk applet leads to denial of service and possibly code execution when processin
CVE-2021-42379  CVSS 7.2  EPSS 2.9%  A use-after-free in Busybox's awk applet leads to denial of service and possibly code execution when processin
CVE-2021-42380  CVSS 7.2  EPSS 3.1%  A use-after-free in Busybox's awk applet leads to denial of service and possibly code execution when processin
CVE-2021-42381  CVSS 7.2  EPSS 2.9%  A use-after-free in Busybox's awk applet leads to denial of service and possibly code execution when processin
CVE-2021-42382  CVSS 7.2  
```

### [HIGH] uClibc-ng 1.0.28: 3 known vulnerabilities

- Where: `03-squashfs/lib/ld-uClibc-1.0.28.so`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence medium
- Why it matters: Public vulnerabilities, often with public exploits, exist for this version.
- Fix: Update to a maintained version, and track components with an SBOM.

```
CVE-2022-30295  CVSS 6.5  EPSS 11.2%  uClibc-ng through 1.0.40 and uClibc through 0.9.33.2 use predictable DNS transaction IDs that may lead to DNS 
CVE-2021-43523  CVSS 9.6  EPSS 3.1%  In uClibc and uClibc-ng before 1.0.39, incorrect handling of special characters in domain names returned by DN
CVE-2021-27419  CVSS 7.3  EPSS 1.7%  uClibc-ng versions prior to 1.0.37 are vulnerable to integer wrap-around in functions malloc-simple. This impr
```

### [HIGH] Telnet server can be started by the program recorder

- Where: `07-squashfs/apps/recorder`
- CWE-319, OWASP I2 (Insecure network services), ETSI EN 303 645 5.6, confidence medium
- Why it matters: Telnet sends passwords in clear text and is the main target of IoT botnets such as Mirai.
- Fix: Remove telnetd from the image. Use SSH with keys, disabled by default.

```
telnetd &
```

### [MEDIUM] 11 of 11 network programs lack exploit protections

- Where: `07-squashfs/apps/recorder`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.6, confidence confirmed
- Why it matters: Without NX, stack canaries, PIE and RELRO, a memory bug is much easier to turn into code execution.
- Fix: Build with -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now,-z,noexecstack.

```
07-squashfs/apps/recorder: missing CANARY, PIE
07-squashfs/apps/system_call_server: missing CANARY, PIE
07-squashfs/apps/mv_watchdog: missing CANARY, PIE
03-squashfs/bin/busybox: missing CANARY, PIE
07-squashfs/apps/log_upload: missing CANARY, PIE
07-squashfs/apps/log_record: missing CANARY, PIE
06-squashfs/sbin/hostapd: missing CANARY, PIE
06-squashfs/sbin/iwconfig: missing CANARY, PIE
06-squashfs/sbin/wpa_supplicant: missing CANARY, PIE
06-squashfs/sbin/hostapd_cli: missing CANARY, PIE
06-squashfs/sbin/wpa_cli: missing CANARY, PIE
```

### [MEDIUM] Default Wi-Fi key or shared secret '12345678'

- Where: `03-squashfs/etc/bak/reset/hostapd.conf` line 8
- CWE-312, OWASP I1 (Weak, guessable, or hardcoded passwords), ETSI EN 303 645 5.4, confidence high
- Why it matters: Default Wi-Fi keys and shared secrets are public knowledge once the firmware is unpacked.
- Fix: Leave the secret empty and make the feature unusable until the owner sets one.

```
03-squashfs/etc/bak/reset/hostapd.conf:8  wpa_passphrase=12345678
05-jffs2/wificonf/hostapd.conf:10  wpa_passphrase=12345678
05-jffs2/wificonf/hostapd_atbm.conf:14  wpa_passphrase=12345678
```

### [MEDIUM] mv\_watchdog: unsafe C functions on network data

- Where: `07-squashfs/apps/mv_watchdog`
- CWE-676, OWASP I3 (Insecure ecosystem interfaces), ETSI EN 303 645 5.13, confidence medium
- Why it matters: strcpy, sprintf and system on network input are the usual source of buffer overflows and command injection.
- Fix: Replace them with bounded functions and use execve with an argument list instead of system.

```
Imports: system
Reasons: 1 unsafe functions; handles network data; missing canary, PIE; network input and shell commands in one program
```

### [MEDIUM] recorder: unsafe C functions on network data

- Where: `07-squashfs/apps/recorder`
- CWE-676, OWASP I3 (Insecure ecosystem interfaces), ETSI EN 303 645 5.13, confidence medium
- Why it matters: strcpy, sprintf and system on network input are the usual source of buffer overflows and command injection.
- Fix: Replace them with bounded functions and use execve with an argument list instead of system.

```
Imports: fscanf, popen, sprintf, sscanf, strcat, strcpy, system
Reasons: 7 unsafe functions; handles network data; missing canary, PIE; network input and shell commands in one program
```

### [MEDIUM] system\_call\_server: unsafe C functions on network data

- Where: `07-squashfs/apps/system_call_server`
- CWE-676, OWASP I3 (Insecure ecosystem interfaces), ETSI EN 303 645 5.13, confidence medium
- Why it matters: strcpy, sprintf and system on network input are the usual source of buffer overflows and command injection.
- Fix: Replace them with bounded functions and use execve with an argument list instead of system.

```
Imports: execl, popen, sscanf, strcpy, system, vsprintf
Reasons: 6 unsafe functions; handles network data; missing canary, PIE; network input and shell commands in one program
```

### [MEDIUM] Stored password '8888'

- Where: `05-jffs2/DDNSClient.ini` line 7
- CWE-1392, OWASP I1 (Weak, guessable, or hardcoded passwords), ETSI EN 303 645 5.1, confidence medium
- Why it matters: A default password that is the same on every device is the most common way IoT devices are taken over.
- Fix: Generate a unique default per device, or force the user to choose a password during setup.

```
05-jffs2/DDNSClient.ini:7  Pwd=8888
```

### [MEDIUM] Stored password 'NDExY2YwYzZlNDc0MWNmMA=='

- Where: `05-jffs2/mvconf/user_info.ini` line 3
- CWE-1392, OWASP I1 (Weak, guessable, or hardcoded passwords), ETSI EN 303 645 5.1, confidence medium
- Why it matters: A default password that is the same on every device is the most common way IoT devices are taken over.
- Fix: Generate a unique default per device, or force the user to choose a password during setup.

```
05-jffs2/mvconf/user_info.ini:3  Password=NDExY2YwYzZlNDc0MWNmMA==
```

### [MEDIUM] hostapd 2.10: 3 known vulnerabilities

- Where: `06-squashfs/sbin/hostapd`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence medium
- Why it matters: Public vulnerabilities, often with public exploits, exist for this version.
- Fix: Update to a maintained version, and track components with an SBOM.

```
CVE-2022-37660  CVSS 6.5  EPSS 0.4%  In hostapd 2.10 and earlier, the PKEX code remains active even after a successful PKEX association. An attacke
CVE-2026-58374  CVSS 6.5  EPSS 0.4%  In hostapd before 2.12, a missing bounds check in AP-mode Wi-Fi 7 (IEEE 802.11be) Multi-Link Operation (MLO) a
CVE-2025-24912  CVSS 3.7  EPSS 0.8%  hostapd fails to process crafted RADIUS packets properly. When hostapd authenticates wi-fi devices with RADIUS
```

### [MEDIUM] recorder: variable data copied into stack buffers in 4 functions

- Where: `07-squashfs/apps/recorder`
- CWE-78, OWASP I3 (Insecure ecosystem interfaces), ETSI EN 303 645 5.13, confidence medium
- Why it matters: Ghidra shows a call whose argument is not a constant. Whether an attacker controls it needs a manual check.
- Fix: Trace the argument back to its source, then validate or bound it.

```
FUN_00020088, 00020758: strcpy(): unbounded copy from a parameter into a stack buffer
FUN_00020088, 00020834: strcpy(): unbounded copy from a parameter into a stack buffer
FUN_00020b04, 00020b9c: strcpy(): unbounded copy from a parameter into a stack buffer
FUN_00020b04, 00020ba8: strcpy(): unbounded copy from a parameter into a stack buffer
FUN_00020b04, 00020c8c: strcpy(): unbounded copy from a parameter into a stack buffer
FUN_00020d78, 00020e58: strcpy(): unbounded copy from a parameter into a stack buffer
FUN_00020d78, 00020fc0: strcpy(): unbounded copy from a parameter into a stack buffer
FUN_00020d78, 00020fcc: strcpy(): unbounded copy from a parameter into a stack buffer
FUN_000211e0, 00021278: strcpy(): unbounded copy from a parameter into a stack buffer
FUN_000211e0, 00021284: strcpy(): unbounded copy from a parameter into a stack buffer
FUN_000211e0, 0002136c: strcpy(): unbounded copy from a parameter into a stack buffer
```

### [MEDIUM] Program contains a command that starts a telnet server

- Where: `07-squashfs/apps/recorder`
- CWE-506, OWASP I9 (Insecure default settings), ETSI EN 303 645 5.6, confidence medium
- Why it matters: The file matches a pattern seen in backdoors, malware or debug builds.
- Fix: Review the file by hand.

```
0xe38a0: 'telnetd &'
```

### [LOW] FTP server present (ftpd)

- Where: `03-squashfs/bin/ftpd`
- CWE-1188, OWASP I2 (Insecure network services), ETSI EN 303 645 5.6, confidence high
- Why it matters: The program is in the image. No start command was found, but another component may launch it.
- Fix: Remove programs that the product does not need.

### [LOW] Generic TCP server present (tcpsvd)

- Where: `03-squashfs/bin/tcpsvd`
- CWE-1188, OWASP I2 (Insecure network services), ETSI EN 303 645 5.6, confidence high
- Why it matters: The program is in the image. No start command was found, but another component may launch it.
- Fix: Remove programs that the product does not need.

### [LOW] TFTP server present (tftpd)

- Where: `03-squashfs/bin/tftpd`
- CWE-1188, OWASP I2 (Insecure network services), ETSI EN 303 645 5.6, confidence high
- Why it matters: The program is in the image. No start command was found, but another component may launch it.
- Fix: Remove programs that the product does not need.

### [LOW] 48 remote addresses without encryption

- Where: `07-squashfs/apps/recorder`
- CWE-200, OWASP I6 (Insufficient privacy protection), ETSI EN 303 645 5.5, confidence medium
- Why it matters: Useful to learn which servers the device contacts.
- Fix: Document every remote endpoint and use HTTPS for all of them.

```
http://120.24.173.70/device/set-ver
http://alivetype.av380.net/v1/ipc/alivetype?timestamp=%lld&signature=%s
http://docs.oasis-open.org/wsn/b-2
http://docs.oasis-open.org/wsn/bw-2
http://docs.oasis-open.org/wsn/bw-2/NotificationConsumer/Notify
http://docs.oasis-open.org/wsn/bw-2/NotificationProducer/SubscribeResponse
http://docs.oasis-open.org/wsn/bw-2/SubscriptionManager/RenewResponse
http://docs.oasis-open.org/wsn/bw-2/SubscriptionManager/UnsubscribeResponse
http://docs.oasis-open.org/wsn/t-1
http://docs.oasis-open.org/wsn/t-1/TopicExpression/Concrete
http://docs.oasis-open.org/wsnt/t-1/TopicExpression/ConcreteSet
http://docs.oasis-open.org/wsrf/bf-2
http://docs.oasis-open.org/wsrf/r-2
http://docs.oasis-open.org/wsrf/rw-2
http://ipcver.av380.net/device/set-ver
http://logs.av380.net:9191/api/v1/dev/logfile
http://software.es.net/iperf/
http://www.onvif.org/
http://www.onvif.org/onvif/ver10/schema/onvif.xsd
http://www.onvif.org/onvif/ver10/topics/topicns.xml
http://www.onvif.org/ver10/colorspace/YCbCr
http://www.onvif.org/ver10/device/wsdl
http://www.onvif.org/ver10/error
http://www.onvif.org/ver10/events/wsdl
http://www.onvif.org/ver10/events/wsdl/EventPortType/CreatePullPointSubsc
```

### [LOW] 15 private keys in libmbedtls.so.1.0.0

- Where: `07-squashfs/lib/libmbedtls.so.1.0.0`
- CWE-321, OWASP I7 (Insecure data transfer and storage), ETSI EN 303 645 5.4, confidence low
- Why it matters: All devices share the key. An attacker can impersonate a device or decrypt recorded traffic.
- Fix: Generate keys on the device at first boot. Revoke certificates that used this key.

```
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEAyHTEzLn5tXnpRdkUYLB9u5Pyax6fM60Nj4o8VmXl3ETZzGaF
B
...
```

### [INFO] 563 build machine paths in binaries

- Where: ``
- CWE-200, OWASP I6 (Insufficient privacy protection), ETSI EN 303 645 5.4, confidence confirmed
- Why it matters: User names, host names and paths of the build machine are visible in the binaries.
- Fix: Use reproducible builds with path remapping (-ffile-prefix-map).

```
/home/leihaitao/nfs/project/buildroot/buildroot.gcc5/output/build/host-gcc-final-5.5.0/build/arm-anycloud-linux-uclibcgnueabi/libgcc
/home/ubt/project/project/ak300l/AnyCloud39EV300L_SDK_V1.04/os/ak3918ev300_kernel_pdk1.04/include/linux/scatterlist.h
/home/kjf/misc/develop/mvsdk_op/mvsdk_op_develop/mvsdk_dev_framework/build_dir/akv300l/release/lib
/data/home/pc167/00_DXZ/work/wifi
/home/songmengxing/gerrit/300l/os/kernel/include/asm-generic/dma-mapping-common.h
/home/ubt/project/project/ak300l/AnyCloud39EV300L_SDK_V1.04/os/ak3918ev300_kernel_pdk1.04/fs/libfs.c
/home/ubt/project/project/ak300l/AnyCloud39EV300L_SDK_V1.04/os/ak3918ev300_kernel_pdk1.04/drivers/media/v4l2-core/videobuf-core.c
/home/ubt/project/project/ak300l/AnyCloud39EV300L_SDK_V1.04/os/ak3918ev300_kernel_pdk1.04/net/ipv6/ip6_offload.c
/home/ubt/project/project/ak300l/AnyCloud39EV300L_SDK_V1.04/os/ak3918ev300_kernel_pdk1.04/drivers/media/v4l2-core/v4l2-ioctl.c
/home/ubt/project/project/ak300l/AnyCloud39EV300L_SDK_V1.04/os/ak3918ev300_kernel_pdk1.04/net/socket.c
/home/ubt/project/project/ak300l/AnyCloud39EV300L_SDK_V1.04/os/ak3918ev300_kernel_pdk1.04/include/linux/pid_namespace.h
/home/ubt/project/project/ak300l/AnyClou
```

## Components

| Component | Version | Known CVEs | Status |
|---|---|---|---|
| BusyBox | 1.30.1 | 16 | outdated |
| hostapd | 2.10 | 3 | current |
| Linux kernel | 4.4.282 | 4565 | outdated |
| U-Boot | 2019.10 | 17 | outdated |
| uClibc-ng | 1.0.28 | 3 | outdated |
