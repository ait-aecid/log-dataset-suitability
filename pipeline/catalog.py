"""The technique catalog: one entry per ATT&CK technique.

Each entry is (technique, tactic, keywords, pattern, description). A log line matches a
technique when its lowercased text contains at least one keyword and the regular
expression matches. The keyword check is a fast prefilter; a pattern alternative whose
text contains none of the keywords can never fire.

To extend the catalog, append an entry. Keep the keywords lowercase.
"""
from __future__ import annotations

import base64
import re

CATALOG: list[tuple[str, str, tuple[str, ...], re.Pattern, str]] = [
    ("T1083", "Discovery", ("get-childitem", "dir /", "find /", "tree /", "locate ",
                            "ls -"),
     re.compile(r"Get-ChildItem|\bdir\s+/[sab]|\bfind\s+/\S*\s+-name|\btree\s+/[fa]"
                r"|\blocate\s+\S|\bls\s+-[alR]", re.I),
     "file and directory enumeration utilities"),
    ("T1033", "Discovery", ("whoami", "query user", "$env:username", "quser"),
     re.compile(r"\bwhoami\b|\bquery\s+user\b|\bquser\b|\$env:USERNAME", re.I),
     "system owner or logged-on user discovery"),
    ("T1049", "Discovery", ("netstat", "get-nettcpconnection", "ss -", "net use"),
     re.compile(r"\bnetstat\b|Get-NetTCPConnection|\bss\s+-[tulpan]+|\bnet\s+use\b",
                re.I),
     "network connection enumeration"),
    ("T1016", "Discovery", ("ipconfig", "ifconfig", "get-netipaddress", "route print",
                            "netsh interface", "get-netipconfiguration"),
     re.compile(r"\bipconfig\b|\bifconfig\b|Get-NetIPAddress|Get-NetIPConfiguration"
                r"|\broute\s+print\b|\bnetsh\s+interface\b", re.I),
     "system network configuration discovery"),
    ("T1057", "Discovery", ("tasklist", "get-process", "ps aux", "ps -ef",
                            "wmic process"),
     re.compile(r"\btasklist\b|Get-Process\b|\bps\s+aux\b|\bps\s+-ef\b"
                r"|\bwmic\s+process\s+(?:get|list)", re.I),
     "process discovery"),
    ("T1082", "Discovery", ("systeminfo", "win32_operatingsystem", "uname -a",
                            "get-computerinfo", "wmic os get"),
     re.compile(r"\bsysteminfo\b|Win32_OperatingSystem|\buname\s+-a\b"
                r"|Get-ComputerInfo|\bwmic\s+os\s+get", re.I),
     "system information discovery"),
    ("T1018", "Discovery", ("ping", "net view", "arp -a", "nbtstat", "nltest",
                            "get-adcomputer"),
     re.compile(r"\bping(?:\.exe)?\"?\s+-[nc]\s*\d|\bnet\s+view\b|\barp\s+-a\b"
                r"|\bnbtstat\b|\bnltest\b|Get-ADComputer", re.I),
     "remote system discovery by ping sweep, ARP or directory query"),
    ("T1087", "Discovery", ("net user", "get-localuser", "get-aduser", "/etc/passwd"),
     re.compile(r"\bnet\s+user\b|Get-LocalUser|Get-ADUser|/etc/passwd", re.I),
     "account discovery"),
    ("T1069.001", "Discovery", ("net localgroup", "get-localgroupmember"),
     re.compile(r"\bnet\s+localgroup\b|Get-LocalGroupMember", re.I),
     "local permission group discovery"),
    ("T1069.002", "Discovery", ("net group", "get-adgroup"),
     re.compile(r"\bnet\s+group\b|Get-ADGroup", re.I),
     "domain permission group discovery"),
    ("T1007", "Discovery", ("sc query", "get-service", "net start",
                            "systemctl list-units"),
     re.compile(r"\bsc\s+query\b|Get-Service\b|\bnet\s+start\b"
                r"|\bsystemctl\s+list-units", re.I),
     "system service discovery"),
    ("T1012", "Discovery", ("reg query", "get-itemproperty"),
     re.compile(r"\breg\s+query\b|Get-ItemProperty\s+HK", re.I),
     "registry query"),
    ("T1482", "Discovery", ("domain_trusts", "get-adtrust"),
     re.compile(r"domain_trusts|Get-ADTrust", re.I), "domain trust discovery"),
    ("T1046", "Discovery", ("nmap", "masscan", "test-netconnection"),
     re.compile(r"\bnmap\b|\bmasscan\b|Test-NetConnection", re.I),
     "network service scanning"),
    ("T1518.001", "Discovery", ("antivirusproduct", "get-mpcomputerstatus"),
     re.compile(r"AntiVirusProduct|Get-MpComputerStatus", re.I),
     "security software discovery"),
    ("T1003.001", "Credential Access", ("mimikatz", "sekurlsa", "procdump",
                                        "comsvcs", "minidump"),
     re.compile(r"mimikatz|sekurlsa|procdump[^\s]*\s+[^\s]*lsass"
                r"|comsvcs\.dll[^\n]*MiniDump", re.I),
     "LSASS memory credential dumping; bare 'lsass' is excluded because benign "
     "services open that process constantly"),
    ("T1003.002", "Credential Access", ("lsadump::sam", "reg save", "samdump"),
     re.compile(r"lsadump::sam|\breg\s+save\b[^\n]*\b(?:sam|security)\b|samdump",
                re.I),
     "SAM database dumping"),
    ("T1003.004", "Credential Access", ("lsadump::secrets", "lsadump::lsa"),
     re.compile(r"lsadump::(?:secrets|lsa)", re.I), "LSA secrets dumping"),
    ("T1003.008", "Credential Access", ("/etc/shadow", "/etc/passwd"),
     re.compile(r"(?:cat|cp|less|more|strings)\s+/etc/(?:shadow|passwd)"
                r"|unshadow", re.I),
     "reading /etc/passwd and /etc/shadow"),
    ("T1552.001", "Credential Access", ("password", "unattend.xml", "web.config"),
     re.compile(r"(?:grep|findstr)\s+[^\n]*passw|unattend\.xml|web\.config[^\n]*passw",
                re.I),
     "credentials searched for in files"),
    ("T1555", "Credential Access", ("vaultcmd", "login data", "credential manager"),
     re.compile(r"\bvaultcmd\b|Login\s+Data|Credential\s+Manager", re.I),
     "credentials from password stores"),
    ("T1040", "Credential Access", ("tcpdump", "tshark", "windump"),
     re.compile(r"\btcpdump\b|\btshark\b|\bwindump\b", re.I), "network sniffing"),
    ("T1110", "Credential Access", ("hydra", "medusa", "crackmapexec"),
     re.compile(r"\bhydra\b|\bmedusa\b|crackmapexec", re.I), "brute forcing"),
    ("T1059.001", "Execution", ("powershell", "pwsh", "invoke-expression", "iex"),
     re.compile(r"powershell(?:\.exe)?|\bpwsh\b|Invoke-Expression|\bIEX\b", re.I),
     "PowerShell execution"),
    ("T1059.003", "Execution", ("cmd.exe", "cmd /", "comspec"),
     re.compile(r"cmd(?:\.exe)?\s+/[ckq]|%COMSPEC%", re.I),
     "Windows command shell execution"),
    ("T1059.004", "Execution", ("/bin/sh", "/bin/bash", "/bin/dash"),
     re.compile(r"/bin/(?:sh|bash|dash|zsh)\s+-c", re.I), "Unix shell execution"),
    ("T1047", "Execution", ("wmic", "invoke-wmimethod", "invoke_wmi", "win32_process",
                            "get-wmiobject"),
     re.compile(r"\bwmic\b|Invoke-WmiMethod|invoke_wmi|Win32_Process[^\n]*[Cc]reate"
                r"|Get-WmiObject", re.I),
     "Windows Management Instrumentation"),
    ("T1053.005", "Execution", ("schtasks", "register-scheduledtask"),
     re.compile(r"\bschtasks\b|Register-ScheduledTask", re.I), "scheduled task"),
    ("T1053.003", "Execution", ("crontab", "/etc/cron"),
     re.compile(r"\bcrontab\b|/etc/cron", re.I), "cron job"),
    ("T1569.002", "Execution", ("psexec", "sc create", "paexec"),
     re.compile(r"\bpsexec\b|\bpaexec\b|\bsc\s+create\b", re.I),
     "service execution"),
    ("T1055", "Defense Evasion", ("psinject", "virtualalloc", "createremotethread",
                                  "writeprocessmemory", "reflectivepeinjection"),
     re.compile(r"psinject|VirtualAlloc(?:Ex)?|CreateRemoteThread|WriteProcessMemory"
                r"|Invoke-ReflectivePEInjection", re.I),
     "process injection"),
    ("T1021.001", "Lateral Movement", ("mstsc", "3389"),
     re.compile(r"\bmstsc\b|:3389\b|dest_port=3389", re.I), "RDP"),
    ("T1021.002", "Lateral Movement", ("admin$", "ipc$", "c$", "net use \\\\"),
     re.compile(r"\\\\[^\s\\]+\\(?:ADMIN\$|IPC\$|[A-Z]\$)|\bnet\s+use\s+\\\\", re.I),
     "SMB and Windows admin shares"),
    ("T1021.006", "Lateral Movement", ("winrs", "enter-pssession", "new-pssession",
                                       "invoke-command"),
     re.compile(r"\bwinrs\b|Enter-PSSession|New-PSSession"
                r"|Invoke-Command[^\n]*-ComputerName", re.I),
     "Windows Remote Management"),
    ("T1547.001", "Persistence", ("currentversion\\run", "currentversion/run"),
     re.compile(r"CurrentVersion[\\/]Run", re.I), "registry run key persistence"),
    ("T1543.003", "Persistence", ("new-service", "sc create"),
     re.compile(r"New-Service\b|\bsc\s+create\b", re.I),
     "Windows service creation"),
    ("T1546.003", "Persistence", ("__eventfilter", "commandlineeventconsumer",
                                  "__filtertoconsumerbinding"),
     re.compile(r"__EventFilter|CommandLineEventConsumer|__FilterToConsumerBinding",
                re.I),
     "WMI event subscription persistence"),
    ("T1098", "Persistence", ("net user", "net localgroup"),
     re.compile(r"\bnet\s+user\s+\S+\s+\S+\s+/add|\bnet\s+localgroup\s+\S+[^\n]*/add",
                re.I),
     "account creation or group modification"),
    ("T1070.004", "Defense Evasion", ("del /", "remove-item", "rm -rf", "shred ",
                                      "unlink"),
     re.compile(r"\bdel\s+/[fqs]|Remove-Item\b|\brm\s+-[rf]{1,2}\b|\bshred\s+",
                re.I),
     "file deletion"),
    ("T1070.001", "Defense Evasion", ("wevtutil", "clear-eventlog"),
     re.compile(r"wevtutil\s+cl|Clear-EventLog", re.I), "clearing Windows event logs"),
    ("T1070.003", "Defense Evasion", ("history -c", "bash_history"),
     re.compile(r"history\s+-c|\.bash_history", re.I), "clearing command history"),
    ("T1070.009", "Defense Evasion", ("reg delete", "remove-itemproperty"),
     re.compile(r"\breg\s+delete\b|Remove-ItemProperty", re.I),
     "removal of a persistence artefact"),
    ("T1112", "Defense Evasion", ("reg add", "itemproperty"),
     re.compile(r"\breg\s+add\b|(?:Set|New)-ItemProperty", re.I),
     "registry or item property modification"),
    ("T1562.001", "Defense Evasion", ("scriptblocklogging", "amsiinitfailed",
                                      "set-mppreference", "windefend",
                                      "advfirewall set"),
     re.compile(r"ScriptBlockLogging|amsiInitFailed|Set-MpPreference[^\n]*Disable"
                r"|Stop-Service[^\n]*WinDefend|netsh\s+advfirewall\s+set[^\n]*off",
                re.I),
     "disabling or modifying security tooling"),
    ("T1027", "Defense Evasion", ("-enc", "frombase64string", "-encodedcommand"),
     re.compile(r"-e(?:nc|ncodedcommand)\s+[A-Za-z0-9+/=]{40,}|FromBase64String",
                re.I),
     "encoded or obfuscated command"),
    ("T1548.002", "Privilege Escalation", ("eventvwr", "fodhelper", "bypassuac",
                                           "bypass uac"),
     re.compile(r"\beventvwr\b|\bfodhelper\b|bypass[\s_-]?uac", re.I),
     "UAC bypass"),
    ("T1218.011", "Defense Evasion", ("rundll32",),
     re.compile(r"\brundll32\b", re.I), "rundll32 proxy execution"),
    ("T1218.010", "Defense Evasion", ("regsvr32",),
     re.compile(r"\bregsvr32\b", re.I), "regsvr32 proxy execution"),
    ("T1197", "Defense Evasion", ("bitsadmin", "start-bitstransfer"),
     re.compile(r"\bbitsadmin\b|Start-BitsTransfer", re.I), "BITS job"),
    ("T1113", "Collection", ("screenshot", "copyfromscreen"),
     re.compile(r"screenshot|CopyFromScreen", re.I), "screen capture"),
    ("T1560.001", "Collection", ("compress-archive", "7z ", "rar a", "tar -c"),
     re.compile(r"Compress-Archive|\b7z\s+a\b|\brar\s+a\b|\btar\s+-c", re.I),
     "archive collected data via utility"),
    ("T1105", "Command and Control", ("certutil", "invoke-webrequest", "downloadfile",
                                      "downloadstring", "wget ", "curl ", "bitsadmin"),
     re.compile(r"certutil[^\n]*-urlcache|Invoke-WebRequest|DownloadFile"
                r"|DownloadString|\bwget\s+http|\bcurl\s+[^\n]*http"
                r"|bitsadmin[^\n]*/transfer", re.I),
     "ingress tool transfer"),
    ("T1071.001", "Command and Control", ("user-agent", "webclient", "http://",
                                          "https://"),
     re.compile(r"User-Agent|System\.Net\.WebClient|https?://", re.I),
     "web protocol C2"),
    ("T1572", "Command and Control", ("plink", "ngrok", "ssh -l", "ssh -r"),
     re.compile(r"\bplink\b|\bngrok\b|\bssh\s+-[LR]\b", re.I),
     "protocol tunnelling"),
    ("T1490", "Impact", ("vssadmin", "wbadmin", "bcdedit"),
     re.compile(r"vssadmin[^\n]*delete\s+shadows|wbadmin[^\n]*delete"
                r"|bcdedit[^\n]*recoveryenabled\s+no", re.I),
     "inhibit system recovery"),
    ("T1489", "Impact", ("net stop", "stop-service"),
     re.compile(r"\bnet\s+stop\b|Stop-Service\b", re.I), "service stop"),

    ("T1048.003", "Exfiltration", ("dnsteal", "dns-exfil", "nc -", "ncat"),
     re.compile(r"\bdnsteal\b|dns[-_]?exfil|\bn(?:c|cat)\s+-[lenvz]", re.I),
     "exfiltration over an unencrypted non-C2 protocol"),
    ("T1059.006", "Execution", ("python", "pwsh -f", ".py"),
     re.compile(r"\bpython[23]?(?:\.exe)?\s+(?:-c|-m|\S+\.py)", re.I),
     "Python interpreter execution"),
    ("T1068", "Privilege Escalation", ("pwnkit", "pkexec", "dirtycow", "dirtypipe",
                                       "cve-"),
     re.compile(r"\bpwnkit\b|\bpkexec\b|dirty[-_]?(?:cow|pipe)|\bCVE-\d{4}-\d{4,}",
                re.I),
     "exploitation of a local vulnerability for privilege escalation"),
    ("T1120", "Discovery", ("lsusb", "usb_history", "lsblk", "fdisk -l"),
     re.compile(r"\blsusb\b|usb_history|\blsblk\b|\bfdisk\s+-l\b", re.I),
     "peripheral device discovery"),
    ("T1124", "Discovery", ("timedatectl", "hwclock", "net time", "/bin/date"),
     re.compile(r"\btimedatectl\b|\bhwclock\b|\bnet\s+time\b|/bin/date\b", re.I),
     "system time discovery"),
    ("T1133", "Initial Access", ("openvpn", "vpnc", "anyconnect"),
     re.compile(r"\bopenvpn\b|\bvpnc\b|anyconnect", re.I),
     "external remote services, VPN client"),
    ("T1135", "Discovery", ("net share", "smbclient", "showmount", "net view"),
     re.compile(r"\bnet\s+share\b|\bsmbclient\s+-L|\bshowmount\b"
                r"|\bnet\s+view\s+\\\\", re.I),
     "network share discovery"),
    ("T1136.001", "Persistence", ("useradd", "adduser", "net user"),
     re.compile(r"\buseradd\b|\badduser\b|\bnet\s+user\s+\S+\s+\S+\s*/add", re.I),
     "local account creation"),
    ("T1201", "Discovery", ("chage", "login.defs", "net accounts", "passwd -s"),
     re.compile(r"\bchage\s+-l\b|login\.defs|\bnet\s+accounts\b|\bpasswd\s+-S\b",
                re.I),
     "password policy discovery"),
    ("T1497.001", "Defense Evasion", ("dmidecode", "virt-what", "detect-virt",
                                      "lscpu"),
     re.compile(r"\bdmidecode\b|\bvirt-what\b|systemd-detect-virt|\blscpu\b", re.I),
     "virtualisation and sandbox system checks"),
    ("T1505.003", "Persistence", ("eval($_", "shell_exec", "passthru(",
                                  "system($_"),
     re.compile(r"eval\(\s*\$_(?:POST|GET|REQUEST)|shell_exec\s*\(|passthru\s*\("
                r"|system\(\s*\$_", re.I),
     "web shell server software component"),
    ("T1548.003", "Privilege Escalation", ("sudo -l", "visudo", "sudoers"),
     re.compile(r"\bsudo\s+-l\b|\bvisudo\b|/etc/sudoers", re.I),
     "sudo and sudo caching abuse"),
    ("T1552.004", "Credential Access", ("id_rsa", "id_ed25519", ".pem",
                                        "ssh/id_"),
     re.compile(r"\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\.ssh/id_|\S+\.pem\b", re.I),
     "unsecured private keys"),
    ("T1556.003", "Credential Access", ("pam.d", "pam_unix", "pam_exec"),
     re.compile(r"/etc/pam\.d|\bpam_unix\b|\bpam_exec\b", re.I),
     "modification of the PAM authentication process"),
    ("T1614", "Discovery", ("/etc/timezone", "localectl", "locale"),
     re.compile(r"/etc/timezone|\blocalectl\b|\blocale\s*$|\blocale\s+-a\b", re.I),
     "system location discovery"),
    ("T1615", "Discovery", ("gpresult", "get-gpo", "sysvol"),
     re.compile(r"\bgpresult\b|Get-GPO\b|\\sysvol\b", re.I),
     "group policy discovery"),
    ("T1595.002", "Reconnaissance", ("nikto", "wpscan", "nessus", "openvas",
                                     "acunetix"),
     re.compile(r"\bnikto\b|\bwpscan\b|\bnessus\b|\bopenvas\b|acunetix", re.I),
     "active vulnerability scanning, seen from the target side"),
    ("T1595.003", "Reconnaissance", ("dirb", "gobuster", "ffuf", "dirbuster",
                                     "wfuzz"),
     re.compile(r"\bdirb(?:uster)?\b|\bgobuster\b|\bffuf\b|\bwfuzz\b", re.I),
     "active wordlist scanning, seen from the target side"),
]

# The first catalog version had 56 entries; these 18 were added later. `score` reports the
# hits without them as `hits_first_56`.
ADDED_PATTERNS = frozenset({
    "T1048.003", "T1059.006", "T1068", "T1120", "T1124", "T1133", "T1135", "T1136.001", "T1201",
    "T1497.001", "T1505.003", "T1548.003", "T1552.004", "T1556.003", "T1614", "T1615",
    "T1595.002", "T1595.003",
})


# Optional decoders. Some logs hide the command line in an encoding; a decoder appends the
# plaintext to the line before matching. They are switched on per dataset (`decode:`).

ENC_RE = re.compile(r"-e(?:nc|ncodedcommand)?\s+([A-Za-z0-9+/=]{40,})", re.I)
HEX_FIELD_RE = re.compile(r"\b(?:proctitle|cmd)=((?:[0-9A-Fa-f]{2}){4,})(?![0-9A-Fa-f])")
CACHE_LIMIT = 10_000  # decoded payloads kept in memory per decoder; affects speed only
_base64_cache: dict[str, str] = {}
_hex_cache: dict[str, str] = {}


def _cached(cache: dict[str, str], blob: str, decode) -> str:
    if blob in cache:
        return cache[blob]
    text = decode(blob)
    if len(cache) < CACHE_LIMIT:
        cache[blob] = text
    return text


def _decode_base64(blob: str) -> str:
    try:
        candidate = base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-16-le", errors="replace")
    except ValueError:
        return ""
    return candidate if candidate.count("\ufffd") <= len(candidate) * 0.2 else ""


def _decode_hex(blob: str) -> str:
    candidate = bytes.fromhex(blob).replace(b"\x00", b" ").decode("utf-8", errors="replace")
    printable = sum(1 for c in candidate if c.isprintable())
    return candidate.strip() if candidate.strip() and printable >= len(candidate) * 0.9 else ""


def decoded_base64(message: str) -> str:
    """Plaintext of a PowerShell `-enc` / `-EncodedCommand` payload (UTF-16LE base64)."""
    match = ENC_RE.search(message)
    return _cached(_base64_cache, match.group(1), _decode_base64) if match else ""


def decoded_hex(message: str) -> str:
    """Plaintext of hex-encoded auditd `proctitle=` and `cmd=` fields."""
    texts = (_cached(_hex_cache, m.group(1), _decode_hex) for m in HEX_FIELD_RE.finditer(message))
    return " ".join(t for t in texts if t)


DECODERS = {"base64": decoded_base64, "hex": decoded_hex}


def techniques_in(message: str) -> list[tuple[str, str]]:
    """All (technique, tactic) pairs whose keywords and pattern match the line."""
    lowered = message.lower()
    return [(code, tactic) for code, tactic, keywords, pattern, _ in CATALOG
            if any(k in lowered for k in keywords) and pattern.search(message)]
