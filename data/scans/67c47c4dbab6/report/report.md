# Firmware security report: Netgear WNAP320

- **Risk score:** 100/100 (grade F)
- **Procurement verdict:** reject
- **SHA-256:** `9524aa1fa74cdf03ba045d99d389d8911e276f449a7c1ca660b13f5bb6197e02`
- **Scanned:** 2026-12-22 15:56, FirmScope 1.0.0

| Critical | High | Medium | Low | Info |
|---|---|---|---|---|
| 10 | 16 | 15 | 3 | 1 |

## Findings

### [CRITICAL] Account 'root' has an empty password

- Where: `02-squashfs/etc/shadow` line 1
- CWE-258, OWASP I1 (Weak, guessable, or hardcoded passwords), ETSI EN 303 645 5.1, confidence confirmed
- Why it matters: Anyone who reaches a login prompt (telnet, SSH, serial) gets in without a password.
- Fix: Lock the account ('*' in the shadow file) or force a unique password at first boot.

```
root::10933:0:99999:7:::
```

### [CRITICAL] Account 'admin' has an empty password

- Where: `02-squashfs/etc/shadow` line 12
- CWE-258, OWASP I1 (Weak, guessable, or hardcoded passwords), ETSI EN 303 645 5.1, confidence confirmed
- Why it matters: Anyone who reaches a login prompt (telnet, SSH, serial) gets in without a password.
- Fix: Lock the account ('*' in the shadow file) or force a unique password at first boot.

```
admin::10933:0:99999:7:::
```

### [CRITICAL] SNMP write community 'private'

- Where: `02-squashfs/etc/default-config` line 381
- CWE-1392, OWASP I2 (Insecure network services), ETSI EN 303 645 5.1, confidence confirmed
- Why it matters: 'public' and 'private' let anyone on the network read or change the configuration.
- Fix: Disable SNMP v1/v2c or require SNMPv3 with unique credentials.

```
02-squashfs/etc/default-config:381  system:remoteSettings:readWriteCommunity private
02-squashfs/etc/snmpd.conf:21  rwcommunity  private
```

### [CRITICAL] 11 published vulnerabilities for WNAP320, 10 for this version

- Where: ``
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence high
- Why it matters: Public advisories exist for this model. Check which versions each one affects.
- Fix: Install the newest vendor firmware, or replace the device if it is no longer supported.

```
CVE-2016-1555 (CVSS 9.8) (1) boardData102.php, (2) boardData103.php, (3) boardDataJP.php, (4) boardDataNA.php, and (5) boardDataWW.php in Netgear WN604 before 3.3.3 and WN802Tv2, WNAP21
CVE-2016-1557 (CVSS 9.8) Netgear WNAP320, WNDAP350, and WNDAP360 before 3.5.5.0 reveal wireless passwords and administrative usernames and passwords over SNMP.
CVE-2018-21097 (CVSS 9.8) Certain NETGEAR devices are affected by a stack-based buffer overflow by an unauthenticated attacker. This affects WAC505 before 5.0.5.4, WAC510 before 5.0.5.4,
CVE-2018-21120 (CVSS 8.0) Certain NETGEAR devices are affected by CSRF. This affects WAC120 before 2.1.7, WAC505 before 5.0.5.4, WAC510 before 5.0.5.4, WNAP320 before 3.7.11.4, WNAP210v2
CVE-2016-1556 (CVSS 7.5) Information disclosure in Netgear WN604 before 3.3.3; WNAP210, WNAP320, WNDAP350, and WNDAP360 before 3.5.5.0; and WND930 before 2.0.11 allows remote attackers 
CVE-2018-21096 (CVSS 7.4) Certain NETGEAR devices are affected by CSRF. This affects WAC120 before 2.1.7, WAC505 before 5.0.5.4, WAC510 before 5.0.5.4, WNAP320 before 3.7.11.4, WNAP210v2
CVE-2018-21094 (CVSS 7.3) Certain NETGEAR devices are affected by incorrect configuration of security setti
```

### [CRITICAL] exec() runs request data (macAddress, reginfo), no login check

- Where: `02-squashfs/home/www/boardDataNA.php` line 12
- CWE-78, OWASP I3 (Insecure ecosystem interfaces), ETSI EN 303 645 5.13, confidence high
- Why it matters: A crafted request can run commands on the device, usually as root.
- Fix: Do not build shell commands from request data. Use allow-lists and escapeshellarg, or avoid the shell.

```
exec("wr_mfg_data -m ".$_REQUEST['macAddress']." -c ".$_REQUEST['reginfo'],$dummy,$res);
```

### [CRITICAL] exec() runs request data (macAddress, reginfo), no login check

- Where: `02-squashfs/home/www/boardDataWW.php` line 11
- CWE-78, OWASP I3 (Insecure ecosystem interfaces), ETSI EN 303 645 5.13, confidence high
- Why it matters: A crafted request can run commands on the device, usually as root.
- Fix: Do not build shell commands from request data. Use allow-lists and escapeshellarg, or avoid the shell.

```
exec("wr_mfg_data -m ".$_REQUEST['macAddress']." -c ".$_REQUEST['reginfo'],$dummy,$res);
```

### [CRITICAL] lighttpd 1.4.18: 17 known vulnerabilities

- Where: `02-squashfs/sbin/lighttpd`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence medium
- Why it matters: Public vulnerabilities, often with public exploits, exist for this version.
- Fix: Update to a maintained version, and track components with an SBOM.

```
CVE-2019-11072  CVSS 9.8  EPSS 73.8%  lighttpd before 1.4.54 has a signed integer overflow, which might allow remote attackers to cause a denial of 
CVE-2014-2323  CVSS 9.8  EPSS 62.8%  SQL injection vulnerability in mod_mysql_vhost.c in lighttpd before 1.4.35 allows remote attackers to execute 
CVE-2014-2324  CVSS 5.0  EPSS 29.5%  Multiple directory traversal vulnerabilities in (1) mod_evhost and (2) mod_simple_vhost in lighttpd before 1.4
CVE-2011-4362  CVSS 5.0  EPSS 21.1%  Integer signedness error in the base64_decode function in the HTTP authentication functionality (http_auth.c) 
CVE-2018-19052  CVSS 7.5  EPSS 13.7%  An issue was discovered in mod_alias_physical_handler in mod_alias.c in lighttpd before 1.4.50. There is poten
CVE-2008-1270  CVSS 5.0  EPSS 12.3%  mod_userdir in lighttpd 1.4.18 and earlier, when userdir.path is not set, uses a default of $HOME, which might
CVE-2010-0295  CVSS 5.0  EPSS 12.1%  lighttpd before 1.4.26, and 1.5.x, allocates a buffer for each read operation that occurs for a request, which
CVE-2013-4559  CVSS 7.6  EPSS 10.7%  lighttpd before 1.4.33 does not check the return value of the (1) setuid, (2) setgid, or (3) setgroups functio
CVE-2008-4359 
```

### [CRITICAL] OpenSSL 0.9.8l: 72 known vulnerabilities

- Where: `02-squashfs/sbin/lighttpd`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence medium
- Why it matters: Public vulnerabilities, often with public exploits, exist for this version.
- Fix: Update to a maintained version, and track components with an SBOM.

```
CVE-2014-3566  CVSS 3.4  EPSS 100.0%  The SSL protocol 3.0, as used in OpenSSL through 1.0.1i and other products, uses nondeterministic CBC padding,
CVE-2014-0195  CVSS 6.8  EPSS 100.0%  The dtls1_reassemble_fragment function in d1_both.c in OpenSSL before 0.9.8za, 1.0.0 before 1.0.0m, and 1.0.1 
CVE-2015-4000  CVSS 3.7  EPSS 99.9%  The TLS protocol 1.2 and earlier, when a DHE_EXPORT ciphersuite is enabled on a server but not on a client, do
CVE-2015-0204  CVSS 4.3  EPSS 98.8%  The ssl3_get_key_exchange function in s3_clnt.c in OpenSSL before 0.9.8zd, 1.0.0 before 1.0.0p, and 1.0.1 befo
CVE-2014-0224  CVSS 7.4  EPSS 95.3%  OpenSSL before 0.9.8za, 1.0.0 before 1.0.0m, and 1.0.1 before 1.0.1h does not properly restrict processing of 
CVE-2016-2107  CVSS 5.9  EPSS 88.3%  The AES-NI implementation in OpenSSL before 1.0.1t and 1.0.2 before 1.0.2h does not consider memory allocation
CVE-2014-0221  CVSS 4.3  EPSS 86.4%  The dtls1_get_message_fragment function in d1_both.c in OpenSSL before 0.9.8za, 1.0.0 before 1.0.0m, and 1.0.1
CVE-2014-3470  CVSS 4.3  EPSS 84.2%  The ssl3_send_client_key_exchange function in s3_clnt.c in OpenSSL before 0.9.8za, 1.0.0 before 1.0.0m, and 1.
CVE-2016-2108 
```

### [CRITICAL] PHP 5.2.3: 347 known vulnerabilities

- Where: `02-squashfs/usr/local/bin/php`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence medium
- Why it matters: Public vulnerabilities, often with public exploits, exist for this version.
- Fix: Update to a maintained version, and track components with an SBOM.

```
CVE-2012-1823  CVSS 9.8  EPSS 100.0%  KEV  sapi/cgi/cgi_main.c in PHP before 5.3.12 and 5.4.x before 5.4.2, when configured as a CGI script (aka php-cgi)
CVE-2018-7584  CVSS 9.8  EPSS 87.0%  In PHP through 5.6.33, 7.0.x before 7.0.28, 7.1.x through 7.1.14, and 7.2.x through 7.2.2, there is a stack-ba
CVE-2019-6977  CVSS 8.8  EPSS 71.5%  gdImageColorMatch in gd_color_match.c in the GD Graphics Library (aka LibGD) 2.2.5, as used in the imagecolorm
CVE-2012-2311  CVSS 7.5  EPSS 69.3%  sapi/cgi/cgi_main.c in PHP before 5.3.13 and 5.4.x before 5.4.3, when configured as a CGI script (aka php-cgi)
CVE-2014-8142  CVSS 7.5  EPSS 55.1%  Use-after-free vulnerability in the process_nested_data function in ext/standard/var_unserializer.re in PHP be
CVE-2014-3515  CVSS 7.5  EPSS 46.4%  The SPL component in PHP before 5.4.30 and 5.5.x before 5.5.14 incorrectly anticipates that certain data struc
CVE-2015-6834  CVSS 9.8  EPSS 45.1%  Multiple use-after-free vulnerabilities in PHP before 5.4.45, 5.5.x before 5.5.29, and 5.6.x before 5.6.13 all
CVE-2015-0231  CVSS 7.5  EPSS 44.4%  Use-after-free vulnerability in the process_nested_data function in ext/standard/var_unserializer.re in PHP be
CVE-2015-0
```

### [CRITICAL] dnsmasq 2.41: 29 known vulnerabilities

- Where: `02-squashfs/usr/local/sbin/dnsmasq`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence medium
- Why it matters: Public vulnerabilities, often with public exploits, exist for this version.
- Fix: Update to a maintained version, and track components with an SBOM.

```
CVE-2023-50387  CVSS 7.5  EPSS 100.0%  Certain DNSSEC aspects of the DNS protocol (in RFC 4033, 4034, 4035, 6840, and related RFCs) allow remote atta
CVE-2017-14492  CVSS 9.8  EPSS 94.5%  Heap-based buffer overflow in dnsmasq before 2.78 allows remote attackers to cause a denial of service (crash)
CVE-2020-25687  CVSS 5.9  EPSS 94.0%  A flaw was found in dnsmasq before version 2.83. A heap-based buffer overflow was discovered in dnsmasq when D
CVE-2020-25683  CVSS 5.9  EPSS 88.8%  A flaw was found in dnsmasq before version 2.83. A heap-based buffer overflow was discovered in dnsmasq when D
CVE-2020-25681  CVSS 8.1  EPSS 88.3%  A flaw was found in dnsmasq before version 2.83. A heap-based buffer overflow was discovered in the way RRSets
CVE-2017-14491  CVSS 9.8  EPSS 86.5%  Heap-based buffer overflow in dnsmasq before 2.78 allows remote attackers to cause a denial of service (crash)
CVE-2017-14495  CVSS 7.5  EPSS 85.4%  Memory leak in dnsmasq before 2.78, when the --add-mac, --add-cpe-id or --add-subnet option is specified, allo
CVE-2017-14493  CVSS 9.8  EPSS 85.2%  Stack-based buffer overflow in dnsmasq before 2.78 allows remote attackers to cause a denial of service (crash
CVE-202
```

### [HIGH] Private key in server.pem

- Where: `02-squashfs/etc/server.pem` line 1
- CWE-321, OWASP I7 (Insecure data transfer and storage), ETSI EN 303 645 5.4, confidence confirmed
- Why it matters: All devices share the key. An attacker can impersonate a device or decrypt recorded traffic.
- Fix: Generate keys on the device at first boot. Revoke certificates that used this key.

```
-----BEGIN RSA PRIVATE KEY-----
MIICXgIBAAKBgQD5pwOnLVd8qgh/LLeWAKT91K7OhTnbS532HvUbcQd9YV1YkmYB
/nI
...
```

### [HIGH] Fixed SSH host key (ssh-dss)

- Where: `02-squashfs/etc/dropbear/dropbear_dss_host_key`
- CWE-321, OWASP I7 (Insecure data transfer and storage), ETSI EN 303 645 5.4, confidence confirmed
- Why it matters: Every device presents the same SSH identity, so man-in-the-middle attacks go unnoticed.
- Fix: Delete host keys from the image and generate them at first boot.

```
ssh-dss key, SHA-256 0bde1f83da52c77eb23874c358e2921a2c9c5ce13e750660fa3295e01b8ed85c
```

### [HIGH] Fixed SSH host key (ssh-rsa)

- Where: `02-squashfs/etc/dropbear/dropbear_rsa_host_key`
- CWE-321, OWASP I7 (Insecure data transfer and storage), ETSI EN 303 645 5.4, confidence confirmed
- Why it matters: Every device presents the same SSH identity, so man-in-the-middle attacks go unnoticed.
- Fix: Delete host keys from the image and generate them at first boot.

```
ssh-rsa key, SHA-256 c956f05676b1496bdc1324146729a9946b2e05b83b1e0444f421211bd2e56b68
```

### [HIGH] SNMP read community 'public'

- Where: `02-squashfs/etc/default-config` line 380
- CWE-1392, OWASP I2 (Insecure network services), ETSI EN 303 645 5.1, confidence confirmed
- Why it matters: 'public' and 'private' let anyone on the network read or change the configuration.
- Fix: Disable SNMP v1/v2c or require SNMPv3 with unique credentials.

```
02-squashfs/etc/default-config:380  system:remoteSettings:readOnlyCommunity public
02-squashfs/etc/snmpd.conf:16  rocommunity  public
```

### [HIGH] Stored password 'password'

- Where: `02-squashfs/etc/default-config` line 9
- CWE-1392, OWASP I1 (Weak, guessable, or hardcoded passwords), ETSI EN 303 645 5.1, confidence high
- Why it matters: A default password that is the same on every device is the most common way IoT devices are taken over.
- Fix: Generate a unique default per device, or force the user to choose a password during setup.

```
02-squashfs/etc/default-config:9  system:basicSettings:adminPasswd password
```

### [HIGH] 13 of 13 components are outdated

- Where: `02-squashfs/bin/busybox`
- CWE-1104, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence high
- Why it matters: These versions are older than the oldest release that a new product should ship, so fixes are missing.
- Fix: Move to a supported release and plan regular updates.

```
BusyBox 1.11.0  (02-squashfs/bin/busybox)
dnsmasq 2.41  (02-squashfs/usr/local/sbin/dnsmasq)
Dropbear SSH 0.51  (02-squashfs/usr/sbin/dropbear)
hostapd 0.5.9  (02-squashfs/usr/local/bin/hostapd)
lighttpd 1.4.18  (02-squashfs/sbin/lighttpd)
Linux kernel 2.6.23  (03-kernel/kernel.bin)
Net-SNMP 5.4.2.1  (02-squashfs/lib/libnetsnmp.so.15.1.2)
OpenSSL 0.9.8l  (02-squashfs/sbin/lighttpd)
PHP 5.2.3  (02-squashfs/usr/local/bin/php)
Prototype JS 1.6.0  (02-squashfs/home/www/include/scripts/prototype.js)
uClibc 0.9.29  (02-squashfs/lib/ld-uClibc-0.9.29.so)
wpa_supplicant 0.5.8  (02-squashfs/usr/local/bin/wpa_supplicant)
zlib 1.2.3  (02-squashfs/lib/libz.so.1.2.3)
```

### [HIGH] BusyBox 1.11.0: 17 known vulnerabilities

- Where: `02-squashfs/bin/busybox`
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

### [HIGH] Prototype JS 1.6.0: 1 known vulnerabilities

- Where: `02-squashfs/home/www/include/scripts/prototype.js`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence medium
- Why it matters: Public vulnerabilities, often with public exploits, exist for this version.
- Fix: Update to a maintained version, and track components with an SBOM.

```
CVE-2008-7220  CVSS 7.5  EPSS 13.4%  Unspecified vulnerability in Prototype JavaScript framework (prototypejs) before 1.6.0.2 allows attackers to m
```

### [HIGH] uClibc 0.9.29: 2 known vulnerabilities

- Where: `02-squashfs/lib/ld-uClibc-0.9.29.so`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence medium
- Why it matters: Public vulnerabilities, often with public exploits, exist for this version.
- Fix: Update to a maintained version, and track components with an SBOM.

```
CVE-2022-30295  CVSS 6.5  EPSS 11.2%  uClibc-ng through 1.0.40 and uClibc through 0.9.33.2 use predictable DNS transaction IDs that may lead to DNS 
CVE-2021-43523  CVSS 9.6  EPSS 3.1%  In uClibc and uClibc-ng before 1.0.39, incorrect handling of special characters in domain names returned by DN
```

### [HIGH] Net-SNMP 5.4.2.1: 18 known vulnerabilities

- Where: `02-squashfs/lib/libnetsnmp.so.15.1.2`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence medium
- Why it matters: Public vulnerabilities, often with public exploits, exist for this version.
- Fix: Update to a maintained version, and track components with an SBOM.

```
CVE-2025-68615  CVSS 9.8  EPSS 44.7%  net-snmp is a SNMP application library, tools and daemon. Prior to versions 5.9.5 and 5.10.pre2, a specially c
CVE-2015-5621  CVSS 7.5  EPSS 38.3%  The snmp_pdu_parse function in snmp_api.c in net-snmp 5.7.2 and earlier does not remove the varBind variable i
CVE-2018-18065  CVSS 6.5  EPSS 17.7%  _set_key in agent/helpers/table_container.c in Net-SNMP before 5.8 has a NULL Pointer Exception bug that can b
CVE-2020-15861  CVSS 7.8  EPSS 0.5%  Net-SNMP through 5.7.3 allows Escalation of Privileges because of UNIX symbolic link (symlink) following.
CVE-2020-15862  CVSS 7.8  EPSS 0.4%  Net-SNMP through 5.8 has Improper Privilege Management because SNMP WRITE access to the EXTEND MIB provides th
CVE-2018-18066  CVSS 7.5  EPSS 3.5%  snmp_oid_compare in snmplib/snmp_api.c in Net-SNMP before 5.8 has a NULL Pointer Exception bug that can be use
CVE-2019-20892  CVSS 6.5  EPSS 2.3%  net-snmp before 5.8.1.pre1 has a double free in usm_free_usmStateReference in snmplib/snmpusm.c via an SNMPv3 
CVE-2022-24805  CVSS 6.5  EPSS 1.3%  net-snmp provides various tools relating to the Simple Network Management Protocol. Prior to version 5.9.2, a 
CVE-2022-24806  CVS
```

### [HIGH] zlib 1.2.3: 7 known vulnerabilities

- Where: `02-squashfs/lib/libz.so.1.2.3`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence medium
- Why it matters: Public vulnerabilities, often with public exploits, exist for this version.
- Fix: Update to a maintained version, and track components with an SBOM.

```
CVE-2018-25032  CVSS 7.5  EPSS 51.7%  zlib before 1.2.12 allows memory corruption when deflating (i.e., when compressing) if the input has many dist
CVE-2022-37434  CVSS 9.8  EPSS 19.2%  zlib through 1.2.12 has a heap-based buffer over-read or buffer overflow in inflate in inflate.c via a large g
CVE-2016-9841  CVSS 9.8  EPSS 7.5%  inffast.c in zlib 1.2.8 might allow context-dependent attackers to have unspecified impact by leveraging impro
CVE-2016-9843  CVSS 9.8  EPSS 6.0%  The crc32_big function in crc32.c in zlib 1.2.8 might allow context-dependent attackers to have unspecified im
CVE-2023-45853  CVSS 9.8  EPSS 3.4%  MiniZip in zlib through 1.3 has an integer overflow and resultant heap-based buffer overflow in zipOpenNewFile
CVE-2016-9840  CVSS 8.8  EPSS 4.9%  inftrees.c in zlib 1.2.8 might allow context-dependent attackers to have unspecified impact by leveraging impr
CVE-2026-22184  CVSS 7.8  EPSS 0.4%  zlib versions up to and including 1.3.1.2 include a global buffer overflow in the untgz utility located under 
```

### [HIGH] hostapd 0.5.9: 27 known vulnerabilities

- Where: `02-squashfs/usr/local/bin/hostapd`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence medium
- Why it matters: Public vulnerabilities, often with public exploits, exist for this version.
- Fix: Update to a maintained version, and track components with an SBOM.

```
CVE-2020-12695  CVSS 7.5  EPSS 15.2%  The Open Connectivity Foundation UPnP specification before 2020-04-17 does not forbid the acceptance of a subs
CVE-2022-23303  CVSS 9.8  EPSS 3.3%  The implementations of SAE in hostapd before 2.10 and wpa_supplicant before 2.10 are vulnerable to side channe
CVE-2022-23304  CVSS 9.8  EPSS 2.0%  The implementations of EAP-pwd in hostapd before 2.10 and wpa_supplicant before 2.10 are vulnerable to side-ch
CVE-2017-13082  CVSS 8.1  EPSS 4.9%  Wi-Fi Protected Access (WPA and WPA2) that supports IEEE 802.11r allows reinstallation of the Pairwise Transie
CVE-2019-9497  CVSS 8.1  EPSS 5.0%  The implementations of EAP-PWD in hostapd EAP Server and wpa_supplicant EAP Peer do not validate the scalar an
CVE-2019-9498  CVSS 8.1  EPSS 2.2%  The implementations of EAP-PWD in hostapd EAP Server, when built against a crypto library missing explicit val
CVE-2019-9499  CVSS 8.1  EPSS 2.2%  The implementations of EAP-PWD in wpa_supplicant EAP Peer, when built against a crypto library missing explici
CVE-2016-10743  CVSS 7.5  EPSS 2.4%  hostapd before 2.6 does not prevent use of the low-quality PRNG that is reached by an os_random() function cal
CVE-2019-9496  CVS
```

### [HIGH] wpa\_supplicant 0.5.8: 22 known vulnerabilities

- Where: `02-squashfs/usr/local/bin/wpa_supplicant`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence medium
- Why it matters: Public vulnerabilities, often with public exploits, exist for this version.
- Fix: Update to a maintained version, and track components with an SBOM.

```
CVE-2022-23303  CVSS 9.8  EPSS 3.3%  The implementations of SAE in hostapd before 2.10 and wpa_supplicant before 2.10 are vulnerable to side channe
CVE-2022-23304  CVSS 9.8  EPSS 2.0%  The implementations of EAP-pwd in hostapd before 2.10 and wpa_supplicant before 2.10 are vulnerable to side-ch
CVE-2017-13082  CVSS 8.1  EPSS 4.9%  Wi-Fi Protected Access (WPA and WPA2) that supports IEEE 802.11r allows reinstallation of the Pairwise Transie
CVE-2019-9497  CVSS 8.1  EPSS 5.0%  The implementations of EAP-PWD in hostapd EAP Server and wpa_supplicant EAP Peer do not validate the scalar an
CVE-2019-9498  CVSS 8.1  EPSS 2.2%  The implementations of EAP-PWD in hostapd EAP Server, when built against a crypto library missing explicit val
CVE-2019-9499  CVSS 8.1  EPSS 2.2%  The implementations of EAP-PWD in wpa_supplicant EAP Peer, when built against a crypto library missing explici
CVE-2019-9496  CVSS 7.5  EPSS 4.6%  An invalid authentication sequence could result in the hostapd process terminating due to missing state valida
CVE-2017-13077  CVSS 6.8  EPSS 2.4%  Wi-Fi Protected Access (WPA and WPA2) allows reinstallation of the Pairwise Transient Key (PTK) Temporal Key (
CVE-2017-13084  CVSS
```

### [HIGH] Dropbear SSH 0.51: 14 known vulnerabilities

- Where: `02-squashfs/usr/sbin/dropbear`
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

### [HIGH] Linux kernel 2.6.23: 3688 known vulnerabilities

- Where: `03-kernel/kernel.bin`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.3, confidence medium
- Why it matters: Public vulnerabilities, often with public exploits, exist for this version.
- Fix: Update to a maintained version, and track components with an SBOM.

```
CVE-2013-6282  CVSS 8.8  EPSS 39.7%  KEV  The (1) get_user and (2) put_user API functions in the Linux kernel before 3.5.5 on the v6k and v7 ARM platfor
CVE-2013-2094  CVSS 8.4  EPSS 0.0%  KEV  The perf_swevent_init function in kernel/events/core.c in the Linux kernel before 3.8.9 uses an incorrect inte
CVE-2021-22555  CVSS 8.3  EPSS 0.0%  KEV  A heap out-of-bounds write affecting Linux since v2.6.19-rc1 was discovered in net/netfilter/x_tables.c. This 
CVE-2010-3904  CVSS 7.8  EPSS 0.0%  KEV  The rds_page_copy_user function in net/rds/page.c in the Reliable Datagram Sockets (RDS) protocol implementati
CVE-2013-2596  CVSS 7.8  EPSS 0.0%  KEV  Integer overflow in the fb_mmap function in drivers/video/fbmem.c in the Linux kernel before 3.8.9, as used in
CVE-2014-3153  CVSS 7.8  EPSS 0.0%  KEV  The futex_requeue function in kernel/futex.c in the Linux kernel through 3.14.5 does not ensure that calls hav
CVE-2018-14634  CVSS 7.8  EPSS 0.0%  KEV  An integer overflow flaw was found in the Linux kernel's create_elf_tables() function. An unprivileged local u
CVE-2024-53197  CVSS 7.8  EPSS 0.0%  KEV  In the Linux kernel, the following vulnerability has been resolved:

ALSA: usb-audio: Fix p
```

### [HIGH] Telnet server can be started by the program telnet

- Where: `02-squashfs/usr/local/bin/telnet`
- CWE-319, OWASP I2 (Insecure network services), ETSI EN 303 645 5.6, confidence medium
- Why it matters: Telnet sends passwords in clear text and is the main target of IoT botnets such as Mirai.
- Fix: Remove telnetd from the image. Use SSH with keys, disabled by default.

```
/sbin/start-stop-daemon  -S -x /usr/sbin/telnetd
```

### [MEDIUM] 37 of 37 network programs lack exploit protections

- Where: `02-squashfs/usr/bin/wifidog`
- CWE-1395, OWASP I5 (Use of insecure or outdated components), ETSI EN 303 645 5.6, confidence confirmed
- Why it matters: Without NX, stack canaries, PIE and RELRO, a memory bug is much easier to turn into code execution.
- Fix: Build with -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now,-z,noexecstack.

```
02-squashfs/usr/bin/wifidog: missing NX, CANARY, PIE, RELRO
02-squashfs/usr/local/bin/bridge_and_vlan_translator: missing NX, CANARY, PIE, RELRO
02-squashfs/usr/local/bin/client_bridge_tr: missing NX, CANARY, PIE, RELRO
02-squashfs/usr/local/bin/sc_radio: missing NX, CANARY, PIE, RELRO
02-squashfs/usr/local/bin/ssh: missing NX, CANARY, PIE, RELRO
02-squashfs/usr/local/bin/telnet: missing NX, CANARY, PIE, RELRO
02-squashfs/usr/sbin/cli: missing NX, CANARY, PIE, RELRO
02-squashfs/usr/sbin/configd: missing NX, CANARY, PIE, RELRO
02-squashfs/usr/local/bin/nmbd_tr: missing NX, CANARY, PIE, RELRO
02-squashfs/usr/local/bin/syslog: missing NX, CANARY, PIE, RELRO
02-squashfs/usr/local/bin/timezone: missing NX, CANARY, PIE, RELRO
02-squashfs/usr/local/bin/dns: missing NX, CANARY, PIE, RELRO
02-squashfs/usr/local/bin/password: missing NX, CANARY, PIE, RELRO
02-squashfs/usr/sbin/nmbd: missing NX, CANARY, PIE, RELRO
02-squashfs/usr/local/bin/set_radio_cron: missing NX, CANARY, PIE, RELRO
02-squashfs/usr/sbin/conf_get: missing NX, CANARY, PIE, RELRO
02-squashfs/usr/sbin/conf_save: missing NX, CANARY, PIE, RELRO
02-squashfs/usr/sbin/conf_set: missing NX, CANARY, PIE, RELRO
02-squashfs/usr/sbin/mi
```

### [MEDIUM] Weak or expired certificate

- Where: `02-squashfs/etc/server.pem`
- CWE-295, OWASP I7 (Insecure data transfer and storage), ETSI EN 303 645 5.5, confidence confirmed
- Why it matters: Short keys, MD5/SHA-1 signatures and expired certificates undermine TLS.
- Fix: Issue per-device certificates with RSA 2048+ or ECDSA P-256 and SHA-256.

```
CN=Netgear HTTPS,L=Sunnyvale,ST=CA,C=US: RSA key has only 1024 bits, signed with SHA1, expired on 2019-04-01
```

### [MEDIUM] Default Wi-Fi key or shared secret 'sharedsecret'

- Where: `02-squashfs/etc/default-config` line 32
- CWE-312, OWASP I1 (Weak, guessable, or hardcoded passwords), ETSI EN 303 645 5.4, confidence high
- Why it matters: Default Wi-Fi keys and shared secrets are public knowledge once the firmware is unpacked.
- Fix: Leave the secret empty and make the feature unusable until the owner sets one.

```
02-squashfs/etc/default-config:32  system:staSettings:staSettingTable:wlan0:sta0:presharedKey sharedsecret
02-squashfs/etc/default-config:39  system:staSettings:staSettingTable:wlan0:sta0:wepPassPhrase sharedsecret
02-squashfs/etc/default-config:94  system:vapSettings:vapSettingTable:wlan0:vap0:presharedKey sharedsecret
02-squashfs/etc/default-config:101  system:vapSettings:vapSettingTable:wlan0:vap0:wepPassPhrase sharedsecret
02-squashfs/etc/default-config:116  system:vapSettings:vapSettingTable:wlan0:vap1:presharedKey sharedsecret
02-squashfs/etc/default-config:123  system:vapSettings:vapSettingTable:wlan0:vap1:wepPassPhrase sharedsecret
02-squashfs/etc/default-config:138  system:vapSettings:vapSettingTable:wlan0:vap2:presharedKey sharedsecret
02-squashfs/etc/default-config:145  system:vapSettings:vapSettingTable:wlan0:vap2:wepPassPhrase sharedsecret
02-squashfs/etc/default-config:160  system:vapSettings:vapSettingTable:wlan0:vap3:presharedKey sharedsecret
02-squashfs/etc/default-config:167  system:vapSettings:vapSettingTable:wlan0:vap3:wepPassPhrase sharedsecret
02-squashfs/etc/default-config:182  system:vapSettings:vapSettingTable:wlan0:vap4:presharedKey sharedsecret
02-squashf
```

### [MEDIUM] 49 world-writable files

- Where: `02-squashfs/usr/local/bin/80211debug`
- CWE-732, OWASP I9 (Insecure default settings), ETSI EN 303 645 5.6, confidence high
- Why it matters: Any process can change these files, which helps an attacker to stay on the device.
- Fix: Remove write permission for others and mount the root file system read-only.

```
02-squashfs/usr/local/bin/80211debug
02-squashfs/usr/local/bin/TZ.sh
02-squashfs/usr/local/bin/art.sh
02-squashfs/usr/local/bin/assign_static_ip
02-squashfs/usr/local/bin/athdebug
02-squashfs/usr/local/bin/awddebug
02-squashfs/usr/local/bin/bridge_and_vlan_translator
02-squashfs/usr/local/bin/capture_app
02-squashfs/usr/local/bin/client_bridge_tr
02-squashfs/usr/local/bin/date.sh
02-squashfs/usr/local/bin/destroy_secondary_ip
02-squashfs/usr/local/bin/dhcp
02-squashfs/usr/local/bin/dns
02-squashfs/usr/local/bin/dumpregs
02-squashfs/usr/local/bin/firmware-error-check
02-squashfs/usr/local/bin/firmware-upgrade-file
02-squashfs/usr/local/bin/firmware-upgrade-ftp
02-squashfs/usr/local/bin/firmware-upgrade-stage2
02-squashfs/usr/local/bin/firmware-upgrade-tftp
02-squashfs/usr/local/bin/firmware-upgrade-wget
02-squashfs/usr/local/bin/hostapd
02-squashfs/usr/local/bin/hostapd_tr
02-squashfs/usr/local/bin/http_redirect_tr
02-squashfs/usr/local/bin/nmbd_tr
02-squashfs/usr/local/bin/ntp
02-squashfs/usr/local/bin/ntpclient
02-squashfs/usr/local/bin/ntpclient-wrapper
02-squashfs/usr/local/bin/password
02-squashfs/usr/local/bin/php
02-squashfs/usr/local/bin/pktCapture
02-squashfs/usr/local/bin/
```

### [MEDIUM] wifidog: unsafe C functions on network data

- Where: `02-squashfs/usr/bin/wifidog`
- CWE-676, OWASP I3 (Insecure ecosystem interfaces), ETSI EN 303 645 5.13, confidence medium
- Why it matters: strcpy, sprintf and system on network input are the usual source of buffer overflows and command injection.
- Fix: Replace them with bounded functions and use execve with an argument list instead of system.

```
Imports: execvp, fscanf, popen, sprintf, sscanf, strcpy
Reasons: 6 unsafe functions; handles network data; missing NX, canary, PIE, RELRO; network input and shell commands in one program
```

### [MEDIUM] bridge\_and\_vlan\_translator: unsafe C functions on network data

- Where: `02-squashfs/usr/local/bin/bridge_and_vlan_translator`
- CWE-676, OWASP I3 (Insecure ecosystem interfaces), ETSI EN 303 645 5.13, confidence medium
- Why it matters: strcpy, sprintf and system on network input are the usual source of buffer overflows and command injection.
- Fix: Replace them with bounded functions and use execve with an argument list instead of system.

```
Imports: fscanf, popen, sprintf, strcat, strcpy, system
Reasons: 6 unsafe functions; handles network data; missing NX, canary, PIE, RELRO; network input and shell commands in one program
```

### [MEDIUM] client\_bridge\_tr: unsafe C functions on network data

- Where: `02-squashfs/usr/local/bin/client_bridge_tr`
- CWE-676, OWASP I3 (Insecure ecosystem interfaces), ETSI EN 303 645 5.13, confidence medium
- Why it matters: strcpy, sprintf and system on network input are the usual source of buffer overflows and command injection.
- Fix: Replace them with bounded functions and use execve with an argument list instead of system.

```
Imports: fscanf, popen, sprintf, strcat, strcpy, system
Reasons: 6 unsafe functions; handles network data; missing NX, canary, PIE, RELRO; network input and shell commands in one program
```

### [MEDIUM] sc\_radio: unsafe C functions on network data

- Where: `02-squashfs/usr/local/bin/sc_radio`
- CWE-676, OWASP I3 (Insecure ecosystem interfaces), ETSI EN 303 645 5.13, confidence medium
- Why it matters: strcpy, sprintf and system on network input are the usual source of buffer overflows and command injection.
- Fix: Replace them with bounded functions and use execve with an argument list instead of system.

```
Imports: fscanf, popen, sprintf, strcat, strcpy, system
Reasons: 6 unsafe functions; handles network data; missing NX, canary, PIE, RELRO; network input and shell commands in one program
```

### [MEDIUM] ssh: unsafe C functions on network data

- Where: `02-squashfs/usr/local/bin/ssh`
- CWE-676, OWASP I3 (Insecure ecosystem interfaces), ETSI EN 303 645 5.13, confidence medium
- Why it matters: strcpy, sprintf and system on network input are the usual source of buffer overflows and command injection.
- Fix: Replace them with bounded functions and use execve with an argument list instead of system.

```
Imports: fscanf, popen, strcat, strcpy, system
Reasons: 5 unsafe functions; handles network data; missing NX, canary, PIE, RELRO; network input and shell commands in one program
```

### [MEDIUM] Admin pages are also served without TLS

- Where: `02-squashfs/etc/lighttpd.conf`
- CWE-319, OWASP I7 (Insecure data transfer and storage), ETSI EN 303 645 5.5, confidence medium
- Why it matters: Admin passwords and session cookies cross the network in clear text.
- Fix: Serve the admin interface over HTTPS with a per-device certificate.

```
TLS is only set for: $SERVER["socket"] == "0.0.0.0:443"
```

### [MEDIUM] tftp downloads over an unprotected channel

- Where: `02-squashfs/usr/local/bin/art.sh` line 44
- CWE-494, OWASP I4 (Lack of secure update mechanism), ETSI EN 303 645 5.7, confidence medium
- Why it matters: Files fetched over HTTP, FTP or TFTP can be replaced in transit.
- Fix: Use HTTPS and verify a signature before installing anything.

```
02-squashfs/usr/local/bin/art.sh:44  tftp $1 -g -r $ART_MODULE
02-squashfs/usr/local/bin/art.sh:49  tftp $1 -g -r $APPLICATION
02-squashfs/usr/local/bin/firmware-upgrade-tftp:11  tftp -g -l /tmp/firmware.tar -r $1 $2
```

### [MEDIUM] Dynamic code evaluation

- Where: `02-squashfs/home/www/include/libs/Smarty.class.php` line 996
- CWE-95, OWASP I3 (Insecure ecosystem interfaces), ETSI EN 303 645 5.13, confidence medium
- Why it matters: eval turns any input that reaches it into code.
- Fix: Replace eval with explicit logic.

```
return eval($code);
```

### [MEDIUM] Program contains a command that starts a telnet server

- Where: `02-squashfs/usr/local/bin/telnet`
- CWE-506, OWASP I9 (Insecure default settings), ETSI EN 303 645 5.6, confidence medium
- Why it matters: The file matches a pattern seen in backdoors, malware or debug builds.
- Fix: Review the file by hand.

```
0x468e: '/usr/sbin/telnetd '
0x4692: '/sbin/telnetd '
```

### [MEDIUM] wr\_mfg\_data: shell commands built from variable data in cal\_cksum\_n\_wr

- Where: `02-squashfs/usr/bin/wr_mfg_data`
- CWE-78, OWASP I3 (Insecure ecosystem interfaces), ETSI EN 303 645 5.13, confidence low
- Why it matters: Ghidra shows a call whose argument is not a constant. Whether an attacker controls it needs a manual check.
- Fix: Trace the argument back to its source, then validate or bound it.

```
cal_cksum_n_wr, 00401478: system(): the command is a stack buffer
```

### [MEDIUM] wr\_mfg\_data: variable data copied into stack buffers in cal\_cksum\_n\_wr

- Where: `02-squashfs/usr/bin/wr_mfg_data`
- CWE-78, OWASP I3 (Insecure ecosystem interfaces), ETSI EN 303 645 5.13, confidence low
- Why it matters: Ghidra shows a call whose argument is not a constant. Whether an attacker controls it needs a manual check.
- Fix: Trace the argument back to its source, then validate or bound it.

```
cal_cksum_n_wr, 00401478: system(): the command is a stack buffer
```

### [LOW] SNMP agent present (snmpd)

- Where: `02-squashfs/usr/local/sbin/snmpd`
- CWE-1188, OWASP I2 (Insecure network services), ETSI EN 303 645 5.6, confidence high
- Why it matters: The program is in the image. No start command was found, but another component may launch it.
- Fix: Remove programs that the product does not need.

### [LOW] 4 more keys or secrets in configuration files

- Where: `02-squashfs/etc/default-config` line 35
- CWE-312, OWASP I1 (Weak, guessable, or hardcoded passwords), ETSI EN 303 645 5.4, confidence medium
- Why it matters: Default Wi-Fi keys and shared secrets are public knowledge once the firmware is unpacked.
- Fix: Leave the secret empty and make the feature unusable until the owner sets one.

```
02-squashfs/etc/default-config:35  system:staSettings:staSettingTable:wlan0:sta0:wepKey1 b6e6806317
02-squashfs/etc/default-config:36  system:staSettings:staSettingTable:wlan0:sta0:wepKey2 8e6076fdbe
02-squashfs/etc/default-config:37  system:staSettings:staSettingTable:wlan0:sta0:wepKey3 6acee09e76
02-squashfs/etc/default-config:38  system:staSettings:staSettingTable:wlan0:sta0:wepKey4 e617b53cb2
```

### [LOW] 32 remote addresses without encryption

- Where: `02-squashfs/home/www/LOCOMATE_11p/UserGuide.html`
- CWE-200, OWASP I6 (Insufficient privacy protection), ETSI EN 303 645 5.5, confidence medium
- Why it matters: Useful to learn which servers the device contacts.
- Fix: Document every remote endpoint and use HTTPS for all of them.

```
ftp://downloads.netgear.com/files/wag302v2_ref_man_15may06.pdf
http://creativecommons.org/licenses/LGPL/2.1/
http://dean.edwards.name/weblog/2005/10/add-event/
http://dev.rubyonrails.org/ticket/11434
http://diveintomark.org/
http://encytemedia.com/
http://encytemedia.com/event-selectors/
http://internet.e-mail
http://kbserver.netgear.com/products/WNAP320.asp
http://livepipe.net/projects/control_modal/
http://manufacturer.url.here
http://mir.aculo.us
http://model.url.here
http://my.netgear.com/NetgearWS/Product.asmx/IsProductExist
http://script.aculo.us
http://script.aculo.us/
http://snowman.net/projects/ipt_recent/
http://syslinux.zytor.com/pxe.php
http://technet2.microsoft.com/WindowsServer/en/library/a70f1bb7-d2d4-49f0-96d6-4b7414ecfaae1033.mspx?mfr=true
http://www.123.org/
http://www.NETGEAR.com/
http://www.iana.org/assignments/ethernet-numbers
http://www.ilesansfil.org/wiki/WiFiDog
http://www.isc.org/index.pl?/sw/dhcp/authoritative.php
http://www.net-snmp.org/
http://www.netgear.com
http://www.prototypejs.org/
http://www.samba.org/samba/ftp/docs/textdocs/DHCP-Server-Configuration.txt
http://www.sylvainzimmer.com/index.php/archives/2006/06/25/speeding-up-prototypes-selector/
htt
```

### [INFO] 36 build machine paths in binaries

- Where: ``
- CWE-200, OWASP I6 (Insufficient privacy protection), ETSI EN 303 645 5.4, confidence confirmed
- Why it matters: User names, host names and paths of the build machine are visible in the binaries.
- Fix: Use reproducible builds with path remapping (-ffile-prefix-map).

```
/opt/Build/WNAP320_M2_RC/sdk/build/toolchain/LYRA/buildroot/toolchain_build_mips/gcc-4.2.4-final/gcc
/opt/Build/WNAP320_M2_RC/sdk/build/toolchain/LYRA/buildroot/toolchain_build_mips/gcc-4.2.4/gcc/config
/opt/Build/WNAP320_M2_RC/sdk/build/toolchain/LYRA/buildroot/toolchain_build_mips/gcc-4.2.4/gcc/config/fp-bit.h
/opt/Build/WNAP320_M2_RC/sdk/build/toolchain/LYRA/buildroot/toolchain_build_mips/gcc-4.2.4/gcc/libgcc2.c
/opt/Build/WNAP320_M2_RC/sdk/build/toolchain/LYRA/buildroot/toolchain_build_mips/gcc-4.2.4/gcc/libgcc2.h
/opt/Build/WNAP320_M2_RC/sdk/build/toolchain/LYRA/buildroot/toolchain_build_mips/gcc-4.2.4/gcc
/opt/Build/WNAP320_M2_RC/sdk/build/rootfs/LYRA/lib
/opt/Build/WNAP320_M2_RC/sdk/build/rootfs/LYRA/usr/lib/iptables
/opt/Build/WNAP320_M2_RC/arada_nms/configd/libs/lu/xstr.h
/opt/Build/WNAP320_M2_RC/sdk/build/rootfs/LYRA/usr/local/etc/snmp
/opt/Build/WNAP320_M2_RC/sdk/build/rootfs/LYRA/lib/snmp
/opt/Build/WNAP320_M2_RC/sdk/build/rootfs/LYRA/usr/local/share/snmp
/opt/Build/WNAP320_M2_RC/aws_m/linux/ath/if_ath_wireless.c
/opt/Build/WNAP320_M2_RC/sdk/build/projects/LYRA/linux-2.6.23/include/linux/skbuff.h
/opt/Build/WNAP320_M2_RC/sdk/build/rootfs/LYRA/etc/private
/opt/Build/WNAP
```

## Components

| Component | Version | Known CVEs | Status |
|---|---|---|---|
| BusyBox | 1.11.0 | 17 | outdated |
| dnsmasq | 2.41 | 29 | outdated |
| Dropbear SSH | 0.51 | 14 | outdated |
| hostapd | 0.5.9 | 27 | outdated |
| lighttpd | 1.4.18 | 17 | outdated |
| Linux kernel | 2.6.23 | 3688 | outdated |
| Net-SNMP | 5.4.2.1 | 18 | outdated |
| OpenSSL | 0.9.8l | 72 | outdated |
| PHP | 5.2.3 | 347 | outdated |
| Prototype JS | 1.6.0 | 1 | outdated |
| uClibc | 0.9.29 | 2 | outdated |
| wpa\_supplicant | 0.5.8 | 22 | outdated |
| zlib | 1.2.3 | 7 | outdated |
