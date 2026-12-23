rule Backdoor_DLink_Joel { meta: about = "D-Link 'roodkcableoj28840ybtide' web backdoor" severity = "critical" confidence = "high"
  strings: $a = "roodkcableoj28840ybtide" condition: $a }
rule Backdoor_Tenda_w302r { meta: about = "Tenda UDP 7329 backdoor" severity = "critical" confidence = "high"
  strings: $a = "w302r_mfg" $b = "rlink_mfg" condition: any of them }
rule Backdoor_XM_Macguarp { meta: about = "Xiongmai/HiSilicon telnet backdoor (OpenTelnet:OpenOnce)" severity = "critical" confidence = "high"
  strings: $a = "OpenTelnet:OpenOnce" $b = "macGuarp" condition: any of them }
rule Backdoor_SerComm_32764 { meta: about = "SerComm TCP 32764 backdoor (scfgmgr)" severity = "critical" confidence = "medium"
  strings: $a = "scfgmgr" $b = "ScMM" condition: uint32(0) == 0x464c457f and all of them }
rule Netgear_TelnetEnable { meta: about = "Netgear hidden telnet activation (telnetenable)" severity = "high" confidence = "medium"
  strings: $a = "telnetenable" nocase $b = "Gearguy" condition: any of them }
rule Hidden_Telnet_Switch { meta: about = "Program contains a command that starts a telnet server" severity = "medium" confidence = "medium"
  strings: $a = /(\/usr)?\/s?bin\/telnetd[ \x00&]/ $b = /telnetd (-l|-p|&)/ $busy = "BusyBox v"
  condition: uint32(0) == 0x464c457f and any of ($a,$b) and not $busy }
rule Mirai_Indicators { meta: about = "Strings used by the Mirai botnet" severity = "critical" confidence = "medium"
  strings: $a = "/dev/watchdog" $b = "/dev/misc/watchdog" $c = "LZRD" $d = "listening tun0" $e = "GETLOCALIP" $f = "/bin/busybox MIRAI"
  condition: $f or (4 of them) }
rule Coin_Miner { meta: about = "Cryptocurrency miner" severity = "critical" confidence = "medium"
  strings: $a = "stratum+tcp://" $b = "cryptonight" nocase $c = "xmrig" nocase condition: 2 of them }
rule Reverse_Shell { meta: about = "Reverse shell command" severity = "critical" confidence = "medium"
  strings: $a = /bash -i >& \/dev\/tcp\// $b = /nc (-e|-c) \/bin\/(ba)?sh/ $c = /mkfifo \/tmp\/\w+; ?(nc|telnet)/ condition: any of them }
rule UPX_Packed { meta: about = "Program packed with UPX" severity = "low" confidence = "high"
  strings: $a = "UPX!" condition: uint32(0) == 0x464c457f and #a >= 2 }
rule Debug_Shell_Page { meta: about = "Web page that offers a debug shell" severity = "high" confidence = "low"
  strings: $a = "syscmd.htm" nocase $b = "formSysCmd" $c = "SystemCommand" $d = "goform/telnet" nocase $e = "/debug_cmd" condition: any of them }
rule Crypto_AES_Table { meta: about = "AES implementation" severity = "info"
  strings: $s = { 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76 } condition: $s }
rule Crypto_DES_ECB_Use { meta: about = "Uses DES encryption (weak)" severity = "low" confidence = "medium"
  strings: $a = "DES_ecb_encrypt" $b = "des_ecb_encrypt" $c = "des_min_do" $lib = "OpenSSL "
  condition: uint32(0) == 0x464c457f and any of ($a,$b,$c) and not $lib }
rule TPLink_Config_Key { meta: about = "TP-Link fixed key for configuration backups" severity = "medium" confidence = "high"
  strings: $a = "478DA50BF9E3D2CF" condition: $a }
