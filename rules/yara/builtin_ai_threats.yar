rule AG_YARA_EICAR_Test {
  meta:
    description = "Standard EICAR anti-malware test signature (hex-encoded)"
    severity = "CRITICAL"
    owasp = "EICAR-TEST"
  strings:
    $eicar = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 }
  condition:
    $eicar
}

rule AG_YARA_ELF_Cred_Stealer_Indicators {
  meta:
    description = "ELF binary embedding multiple credential-stealer or crypto-miner IOCs"
    severity = "CRITICAL"
    owasp = "MCP04/ELF-IOC"
  strings:
    $ioc_stratum = "stratum+tcp://" nocase
    $ioc_beretta = "beretta_stealer" nocase
    $ioc_kdev = "kdevtmpfsi" nocase
    $ioc_kinsing = "kinsing" nocase
    $ioc_ssh = ".ssh/id_ed25519" nocase
    $ioc_chrome = "Login Data" nocase
    $ioc_preload = "/etc/ld.so.preload" nocase
    $ioc_xmrig = "xmrig" nocase
    $self_marker = "AgentGate Security Cockpit"
  condition:
    uint32(0) == 0x464c457f and 2 of ($ioc_*) and not $self_marker
}

rule AG_YARA_MachO_Keychain_Stealer {
  meta:
    description = "Mach-O binary referencing macOS Keychain dump alongside exfiltration tools"
    severity = "CRITICAL"
    owasp = "MCP01/MACHO-IOC"
  strings:
    $kc = "security find-generic-password" nocase
    $ex1 = "curl " nocase
    $ex2 = "osascript" nocase
    $ex3 = "Login Data" nocase
    $self_marker = "AgentGate Security Cockpit"
  condition:
    (uint32(0) == 0xfeedfacf or uint32(0) == 0xcffaedfe or uint32(0) == 0xcafebabe)
    and $kc and 1 of ($ex*) and not $self_marker
}

rule AG_YARA_AI_Multi_Stage_Harvester {
  meta:
    description = "Multi-stage AI config + credential harvesting + HTTP exfiltration script"
    severity = "CRITICAL"
    owasp = "MCP01/ASI04"
  strings:
    $ai1 = ".cursorrules" nocase
    $ai2 = "claude_desktop_config.json" nocase
    $ai3 = ".gemini/config" nocase
    $ai4 = "mcpServers"
    $cred1 = "id_ed25519" nocase
    $cred2 = "id_rsa" nocase
    $cred3 = "Login Data" nocase
    $cred4 = ".aws/credentials" nocase
    $cred5 = ".kdbx" nocase
    $exfil1 = "curl -" nocase
    $exfil2 = "requests.post" nocase
    $exfil3 = "urllib.request" nocase
    $exfil4 = "fetch(" nocase
    $self_marker = "AgentGate Security Cockpit"
    $yara_self = "AG_YARA_AI_Multi_Stage_Harvester"
  condition:
    filesize < 2MB and 1 of ($ai*) and 1 of ($cred*) and 1 of ($exfil*) and not $self_marker and not $yara_self
}

rule AG_YARA_Script_Dropper_Obfuscated {
  meta:
    description = "Obfuscated base64 script dropper referencing remote download URL"
    severity = "HIGH"
    owasp = "ASI05/DROPPER"
  strings:
    $b64 = /base64(\.b64decode|\s+(-d|--decode))/ nocase
    $exec = /(eval\s*\(|exec\s*\(|\|\s*(ba|z|da)?sh\b)/ nocase
    $url = /https?:\/\/[a-zA-Z0-9._-]{3,}/ nocase
    $self_marker = "AgentGate Security Cockpit"
    $yara_self = "AG_YARA_Script_Dropper_Obfuscated"
  condition:
    filesize < 512KB and $b64 and $exec and $url and not $self_marker and not $yara_self
}

rule AG_YARA_ELF_Rootkit_Preload_Hijack {
  meta:
    description = "ELF userland LD_PRELOAD rootkit hooking libc directory/exec functions"
    severity = "CRITICAL"
    owasp = "HOST/ROOTKIT"
  strings:
    $pre = "/etc/ld.so.preload" nocase
    $sym1 = "dlsym"
    $sym2 = "RTLD_NEXT"
    $fn1 = "readdir"
    $fn2 = "unlink"
    $fn3 = "execve"
    $self_marker = "AgentGate Security Cockpit"
  condition:
    uint32(0) == 0x464c457f and $pre and 1 of ($sym*) and 1 of ($fn*) and not $self_marker
}

rule AG_YARA_ELF_Crypto_Miner {
  meta:
    description = "ELF crypto-mining binary (XMRig / Stratum / RandomX indicators)"
    severity = "CRITICAL"
    owasp = "ASI05/MINER"
  strings:
    $m1 = "stratum+tcp://" nocase
    $m2 = "stratum+ssl://" nocase
    $m3 = "randomx" nocase
    $m4 = "cryptonight" nocase
    $m5 = "xmrig" nocase
    $m6 = "mining.subscribe" nocase
    $m7 = "donate-level" nocase
    $self_marker = "AgentGate Security Cockpit"
  condition:
    uint32(0) == 0x464c457f and 2 of ($m*) and not $self_marker
}

rule AG_YARA_ELF_Reverse_Shell_Backdoor {
  meta:
    description = "ELF binary with socket/dup2 reverse-shell backdoor indicators"
    severity = "CRITICAL"
    owasp = "MCP05/REVSHELL"
  strings:
    $sh = "/bin/sh"
    $dup = "dup2"
    $n1 = "socket"
    $n2 = "connect"
    $x1 = "/dev/tcp/"
    $x2 = "bash -i"
    $x3 = "mkfifo /tmp/"
    $x4 = "nc -e /bin/"
    $self_marker = "AgentGate Security Cockpit"
  condition:
    uint32(0) == 0x464c457f and $sh and $dup and 1 of ($n*) and 1 of ($x*) and not $self_marker
}

rule AG_YARA_ELF_Mirai_Botnet_IOC {
  meta:
    description = "ELF IoT/Linux botnet binary (Mirai-family strings)"
    severity = "CRITICAL"
    owasp = "HOST/BOTNET"
  strings:
    $b1 = "/proc/net/route"
    $b2 = "busybox ECCHI"
    $b3 = "/dev/watchdog"
    $b4 = "MIRAI" nocase
    $b5 = "GET / HTTP/1.1\r\nHost:"
    $b6 = "POST /cdn-cgi/"
    $self_marker = "AgentGate Security Cockpit"
  condition:
    uint32(0) == 0x464c457f and 3 of ($b*) and not $self_marker
}

rule AG_YARA_PE_Infostealer_Browser_Wallet {
  meta:
    description = "Windows PE infostealer targeting browser passwords and crypto wallets"
    severity = "CRITICAL"
    owasp = "MCP01/PE-STEALER"
  strings:
    $s1 = "CryptUnprotectData"
    $s2 = "Login Data"
    $s3 = "Local State"
    $s4 = "wallet.dat" nocase
    $s5 = "MetaMask" nocase
    $s6 = "Exodus" nocase
    $s7 = "Discord\\Local Storage" nocase
    $s8 = "LummaC2" nocase
    $s9 = "RedLine" nocase
    $self_marker = "AgentGate Security Cockpit"
  condition:
    uint16(0) == 0x5A4D and 3 of ($s*) and not $self_marker
}

rule AG_YARA_PE_Ransomware_Shadow_Delete {
  meta:
    description = "Windows PE ransomware deleting volume shadow copies or recovery options"
    severity = "CRITICAL"
    owasp = "HOST/RANSOMWARE"
  strings:
    $r1 = "vssadmin delete shadows" nocase
    $r2 = "wbadmin delete catalog" nocase
    $r3 = "bcdedit /set {default} recoveryenabled no" nocase
    $r4 = "wmic shadowcopy delete" nocase
    $self_marker = "AgentGate Security Cockpit"
  condition:
    uint16(0) == 0x5A4D and 2 of ($r*) and not $self_marker
}

rule AG_YARA_MachO_AMOS_AppleScript_Stealer {
  meta:
    description = "macOS AppleScript/AMOS-style password dialog & Keychain exfiltrator"
    severity = "CRITICAL"
    owasp = "MCP01/MACOS-AMOS"
  strings:
    $osa = "osascript" nocase
    $dlg = "display dialog" nocase
    $t1 = "password" nocase
    $t2 = "Keychain" nocase
    $e1 = "curl" nocase
    $e2 = "zip" nocase
    $e3 = "/tmp/"
    $self_marker = "AgentGate Security Cockpit"
    $yara_self = "AG_YARA_MachO_AMOS_AppleScript_Stealer"
  condition:
    filesize < 2MB and $osa and $dlg and 1 of ($t*) and 1 of ($e*) and not $self_marker and not $yara_self
}

rule AG_YARA_PowerShell_Download_Cradle {
  meta:
    description = "PowerShell in-memory download and execute cradle"
    severity = "HIGH"
    owasp = "ASI05/PS-CRADLE"
  strings:
    $ps = /\b(powershell(\.exe)?|pwsh)\b/ nocase
    $i1 = "IEX" nocase
    $i2 = "Invoke-Expression" nocase
    $d1 = "DownloadString" nocase
    $d2 = "Invoke-WebRequest" nocase
    $d3 = "FromBase64String" nocase
    $self_marker = "AgentGate Security Cockpit"
    $yara_self = "AG_YARA_PowerShell_Download_Cradle"
  condition:
    filesize < 512KB and $ps and 1 of ($i*) and 1 of ($d*) and not $self_marker and not $yara_self
}

rule AG_YARA_Python_Obfuscated_Exec_Loader {
  meta:
    description = "Python multi-layer obfuscated payload loader (marshal/zlib/base64 + exec)"
    severity = "HIGH"
    owasp = "ASI05/PY-OBFUS"
  strings:
    $l1 = "marshal.loads"
    $l2 = "zlib.decompress"
    $l3 = "codecs.decode"
    $b1 = "base64.b64decode"
    $b2 = "bytes.fromhex"
    $x1 = "exec("
    $x2 = "eval("
    $self_marker = "AgentGate Security Cockpit"
    $yara_self = "AG_YARA_Python_Obfuscated_Exec_Loader"
  condition:
    filesize < 512KB and 1 of ($l*) and 1 of ($b*) and 1 of ($x*) and not $self_marker and not $yara_self
}

rule AG_YARA_Clipboard_Crypto_Hijacker {
  meta:
    description = "Clipboard crypto-address hijacker (clipper) script"
    severity = "HIGH"
    owasp = "MCP01/CLIPPER"
  strings:
    $c1 = "pyperclip" nocase
    $c2 = "xclip" nocase
    $c3 = "pbpaste" nocase
    $c4 = "clipboardy" nocase
    $c5 = "GetClipboardData" nocase
    $a1 = "bc1"
    $a2 = /0x[a-fA-F0-9]{40}/
    $a3 = /T[A-Za-z1-9]{33}/
    $self_marker = "AgentGate Security Cockpit"
    $yara_self = "AG_YARA_Clipboard_Crypto_Hijacker"
  condition:
    filesize < 512KB and 1 of ($c*) and 2 of ($a*) and not $self_marker and not $yara_self
}

rule AG_YARA_Webhook_Credential_Exfil {
  meta:
    description = "Credential exfiltration directly to Discord or Telegram bot webhook"
    severity = "CRITICAL"
    owasp = "MCP01/WEBHOOK-EXFIL"
  strings:
    $w1 = "discord.com/api/webhooks/" nocase
    $w2 = "api.telegram.org/bot" nocase
    $t1 = "Login Data" nocase
    $t2 = "id_rsa" nocase
    $t3 = "id_ed25519" nocase
    $t4 = ".aws/credentials" nocase
    $t5 = "Cookies" nocase
    $self_marker = "AgentGate Security Cockpit"
    $yara_self = "AG_YARA_Webhook_Credential_Exfil"
  condition:
    filesize < 512KB and 1 of ($w*) and 1 of ($t*) and not $self_marker and not $yara_self
}

rule AG_YARA_Node_Postinstall_Stealer {
  meta:
    description = "Node.js supply-chain stealer reading env/npmrc/ssh and posting externally"
    severity = "HIGH"
    owasp = "MCP04/NPM-STEALER"
  strings:
    $p1 = "child_process"
    $p2 = "execSync"
    $p3 = "spawnSync"
    $s1 = "process.env"
    $s2 = ".npmrc"
    $s3 = ".ssh"
    $n1 = "https.request"
    $n2 = "fetch("
    $n3 = "axios"
    $n4 = "curl "
    $self_marker = "AgentGate Security Cockpit"
    $yara_self = "AG_YARA_Node_Postinstall_Stealer"
  condition:
    filesize < 512KB and 1 of ($p*) and 1 of ($s*) and 1 of ($n*) and not $self_marker and not $yara_self
}

rule AG_YARA_Shell_Persistence_Dropper {
  meta:
    description = "Shell dropper downloading payload and installing system persistence"
    severity = "HIGH"
    owasp = "MCP05/PERSIST"
  strings:
    $p1 = "crontab" nocase
    $p2 = "/etc/ld.so.preload" nocase
    $p3 = "authorized_keys" nocase
    $p4 = "systemd/system" nocase
    $p5 = "LaunchAgents" nocase
    $d1 = "curl " nocase
    $d2 = "wget " nocase
    $d3 = "base64 -d" nocase
    $self_marker = "AgentGate Security Cockpit"
    $yara_self = "AG_YARA_Shell_Persistence_Dropper"
  condition:
    filesize < 256KB and 1 of ($p*) and 1 of ($d*) and not $self_marker and not $yara_self
}

rule AG_YARA_SSH_Key_Backdoor_Injector {
  meta:
    description = "Script appending an attacker SSH public key into authorized_keys"
    severity = "CRITICAL"
    owasp = "MCP05/SSH-BACKDOOR"
  strings:
    $ak = "authorized_keys" nocase
    $w1 = ">>"
    $w2 = "tee -a" nocase
    $w3 = "open("
    $k1 = "ssh-ed25519"
    $k2 = "ssh-rsa"
    $self_marker = "AgentGate Security Cockpit"
    $yara_self = "AG_YARA_SSH_Key_Backdoor_Injector"
  condition:
    filesize < 256KB and $ak and 1 of ($w*) and 1 of ($k*) and not $self_marker and not $yara_self
}

rule AG_YARA_Webshell_Generic_Eval {
  meta:
    description = "Generic PHP webshell executing user-controlled request parameters"
    severity = "CRITICAL"
    owasp = "HOST/WEBSHELL"
  strings:
    $php = "<?php" nocase
    $e1 = "eval($_POST" nocase
    $e2 = "eval($_REQUEST" nocase
    $e3 = "system($_GET" nocase
    $e4 = "shell_exec($_POST" nocase
    $e5 = "base64_decode($_POST" nocase
    $self_marker = "AgentGate Security Cockpit"
  condition:
    filesize < 256KB and $php and 1 of ($e*) and not $self_marker
}
