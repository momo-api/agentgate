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
