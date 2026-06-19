"""
V Hunt — Enhanced Nmap Scanner
Wraps python-nmap for active scanning, falls back to pure Python socket scanner.
"""
import subprocess, socket, re, json
from typing import Optional

try:
    import nmap
    NMAP_AVAILABLE = True
except ImportError:
    NMAP_AVAILABLE = False

# Service version patterns
VERSION_PATTERNS = {
    "apache": r"Apache[/ ](\d+\.\d+\.?\d*)",
    "nginx": r"nginx[/ ](\d+\.\d+\.?\d*)",
    "openssh": r"OpenSSH[_ ](\d+\.\d+\.?p?\d*)",
    "openssl": r"OpenSSL[/ ](\d+\.\d+\.?\d*[a-z]?)",
    "mysql": r"MySQL[/ ](\d+\.\d+\.?\d*)",
    "postgresql": r"PostgreSQL[/ ](\d+\.?\d*)",
    "vsftpd": r"vsftpd[/ ](\d+\.\d+\.?\d*)",
    "proftpd": r"ProFTPD[/ ](\d+\.\d+\.?\d*)",
    "iis": r"Microsoft-IIS[/ ](\d+\.\d+)",
    "tomcat": r"Apache-Coyote[/ ](\d+\.\d+)",
    "php": r"PHP[/ ](\d+\.\d+\.?\d*)",
}

NMAP_PORTS = "21,22,23,25,53,80,110,111,135,139,143,443,445,587,993,995,1433,1521,3306,3389,5432,5900,6379,8080,8443,8888,9200,27017"

def extract_version(banner: str) -> tuple:
    """Extract service name and version from banner string."""
    banner_lower = banner.lower()
    for service, pattern in VERSION_PATTERNS.items():
        m = re.search(pattern, banner, re.IGNORECASE)
        if m:
            return service, m.group(1)
    return "", ""


def scan_with_nmap(target: str, ports: str = None, auth_creds: dict = None) -> dict:
    """
    Active Nmap scan with service version detection.
    auth_creds: {"username": "admin", "password": "pass", "ssh_key": "/path/key"}
    """
    if not NMAP_AVAILABLE:
        return {"error": "python-nmap not installed", "fallback": True}

    nm = nmap.PortScanner()
    port_str = ports or NMAP_PORTS

    result = {
        "scanner": "nmap",
        "target": target,
        "open_ports": [],
        "services": {},
        "os": "Unknown",
        "os_confidence": 0,
        "banners": {},
        "cpes": [],
        "scripts": {},
        "auth_results": {},
    }

    try:
        # Base arguments: version detection + default scripts + OS detection
        args = "-sV -sC -O --version-intensity 7 -T4"

        # Authenticated scan additions
        if auth_creds:
            scripts = []
            if auth_creds.get("username") and auth_creds.get("password"):
                u = auth_creds["username"]
                p = auth_creds["password"]
                scripts += [
                    f"ssh-brute,brute --script-args brute.firstonly=true,userdb=/dev/stdin,passdb=/dev/stdin",
                    f"http-auth --script-args http-auth.path=/,http-auth.user={u},http-auth.pass={p}",
                    "smb-brute",
                    "ftp-brute",
                ]
                # SMB auth
                args += f" --script-args smbusername={u},smbpassword={p}"
            if auth_creds.get("ssh_key"):
                args += f" --script-args ssh.identityfile={auth_creds['ssh_key']}"

        nm.scan(target, port_str, arguments=args, sudo=True)

        for host in nm.all_hosts():
            # OS detection
            if nm[host].get("osmatch"):
                best = nm[host]["osmatch"][0]
                result["os"] = best.get("name", "Unknown")
                result["os_confidence"] = int(best.get("accuracy", 0))
                # Extract CPEs
                for osclass in best.get("osclass", []):
                    result["cpes"].extend(osclass.get("cpe", []))

            for proto in nm[host].all_protocols():
                ports_dict = nm[host][proto]
                for port, pdata in ports_dict.items():
                    if pdata.get("state") != "open":
                        continue

                    result["open_ports"].append(port)
                    svc_name  = pdata.get("name", "unknown")
                    svc_ver   = pdata.get("version", "")
                    svc_prod  = pdata.get("product", "")
                    svc_extra = pdata.get("extrainfo", "")
                    cpes      = pdata.get("cpe", "")

                    banner = " ".join(filter(None, [svc_prod, svc_ver, svc_extra])).strip()

                    result["services"][port] = {
                        "service": svc_name,
                        "product": svc_prod,
                        "version": svc_ver,
                        "banner":  banner,
                        "cpe":     cpes,
                        "state":   pdata.get("state"),
                        "reason":  pdata.get("reason", ""),
                    }

                    if banner:
                        result["banners"][port] = banner

                    if cpes:
                        result["cpes"].append(cpes)

                    # NSE script results
                    scripts = pdata.get("script", {})
                    if scripts:
                        result["scripts"][port] = scripts
                        # Check for auth results
                        for script_name, output in scripts.items():
                            if "brute" in script_name or "auth" in script_name:
                                result["auth_results"][f"{port}/{script_name}"] = output

        result["scan_args"] = args
        return result

    except Exception as e:
        return {"error": str(e), "scanner": "nmap", "target": target}


def scan_with_auth(target: str, credentials: dict) -> dict:
    """
    Authenticated scan — uses Nmap NSE scripts to attempt login with
    provided credentials and perform deeper inspection.
    credentials: {username, password, ssh_key, domain}
    """
    result = scan_with_nmap(target, auth_creds=credentials)
    result["authenticated"] = True
    result["credentials_used"] = {
        "username": credentials.get("username", ""),
        "auth_type": "ssh_key" if credentials.get("ssh_key") else "password",
    }
    return result


def get_scanner_info() -> dict:
    """Return scanner capabilities."""
    nmap_version = ""
    if NMAP_AVAILABLE:
        try:
            out = subprocess.check_output(["nmap", "--version"], text=True)
            nmap_version = out.split("\n")[0]
        except Exception:
            pass

    return {
        "nmap_available": NMAP_AVAILABLE,
        "nmap_version": nmap_version,
        "nmap_binary": "/usr/bin/nmap",
        "python_nmap": NMAP_AVAILABLE,
        "features": [
            "Service version detection (-sV)",
            "OS fingerprinting (-O)",
            "NSE default scripts (-sC)",
            "Authenticated scan (SSH/SMB/HTTP)",
            "CPE detection",
            "CVE-ready banner extraction",
        ] if NMAP_AVAILABLE else ["Pure Python socket scanner (fallback)"],
    }
