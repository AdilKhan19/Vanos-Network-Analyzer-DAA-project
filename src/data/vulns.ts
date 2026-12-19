import type { RemediationStatus, Severity, Vulnerability } from '@/types'
import { cvssToSeverity } from '@/lib/utils'

/**
 * DEMO DATA: CVE identifiers are real public advisories; their mapping to assets,
 * detection dates and remediation status is synthetic.
 */
type Row = [
  cve: string,
  title: string,
  cvss: number,
  category: string,
  assets: string[],
  service: string,
  detected: string,
  status: RemediationStatus,
  epss: number,
  exploited: boolean,
  description: string,
  remediation: string,
]

const CATEGORY_NOTES: Record<string, { exploit: string; impact: string }> = {
  'Remote Code Execution': {
    exploit: 'Network-reachable, no user interaction required. Public proof-of-concept code is widely available and automated scanning has been observed.',
    impact: 'Full compromise of the host and a foothold for lateral movement into adjacent network segments.',
  },
  'Privilege Escalation': {
    exploit: 'Requires an existing low-privilege session. Reliable exploitation techniques are documented publicly.',
    impact: 'Local user can obtain administrative control, enabling credential theft and persistence.',
  },
  'Authentication Bypass': {
    exploit: 'Exploitable remotely against the exposed management or login interface without valid credentials.',
    impact: 'Unauthorised administrative access to the affected system and the data or traffic it controls.',
  },
  Injection: {
    exploit: 'Triggered with a crafted request to an exposed endpoint. Low attack complexity.',
    impact: 'Data exposure or modification, and potential execution of attacker-supplied commands.',
  },
  'Information Disclosure': {
    exploit: 'Attacker can read sensitive data with a crafted request. Typically chained with other weaknesses.',
    impact: 'Leakage of credentials, session tokens or configuration data that accelerates follow-on attacks.',
  },
  'Denial of Service': {
    exploit: 'Remotely triggerable with specially crafted traffic. No authentication required.',
    impact: 'Service degradation or outage of the affected platform.',
  },
}

const ROWS: Row[] = [
  ['CVE-2024-3400', 'PAN-OS GlobalProtect command injection', 10.0, 'Injection', ['fw-edge-01'], 'GlobalProtect', '2026-10-28', 'In Progress', 0.97, true, 'A command injection flaw in the GlobalProtect feature allows an unauthenticated attacker to execute arbitrary code with root privileges on the firewall.', 'Upgrade PAN-OS to a fixed maintenance release and apply the vendor threat-prevention signature until the upgrade is complete.'],
  ['CVE-2021-44228', 'Apache Log4j2 JNDI lookup (Log4Shell)', 10.0, 'Remote Code Execution', ['web-dmz-01', 'app-crm-01'], 'Apache Tomcat', '2026-09-14', 'Open', 0.98, true, 'Log4j2 evaluates JNDI lookups inside logged messages, allowing remote code loading from an attacker-controlled server.', 'Upgrade Log4j2 to 2.17.1 or later and remove the JndiLookup class from vendored packages.'],
  ['CVE-2020-1472', 'Netlogon elevation of privilege (Zerologon)', 10.0, 'Privilege Escalation', ['dc-ad-01'], 'Kerberos / Netlogon', '2026-09-22', 'Open', 0.94, true, 'A cryptographic flaw in the Netlogon secure channel lets an attacker impersonate a domain controller and reset its machine password.', 'Install the August 2020 cumulative update and enforce secure RPC for all machine accounts.'],
  ['CVE-2023-20198', 'Cisco IOS XE web UI privilege escalation', 10.0, 'Authentication Bypass', ['rtr-core-01', 'sw-dmz-01'], 'HTTPS management', '2026-10-05', 'Mitigated', 0.96, true, 'The IOS XE web UI allows an unauthenticated remote attacker to create a privileged account on the device.', 'Disable the HTTP/HTTPS server feature, then upgrade to a fixed IOS XE release.'],
  ['CVE-2023-4966', 'Citrix NetScaler session token disclosure', 9.4, 'Information Disclosure', ['vpn-gw-01'], 'SSL-VPN', '2026-10-11', 'Open', 0.95, true, 'A buffer over-read exposes authenticated session tokens from appliance memory, allowing session hijacking that bypasses MFA.', 'Upgrade to a fixed firmware build and terminate all active sessions after patching.'],
  ['CVE-2023-34362', 'MOVEit Transfer SQL injection', 9.8, 'Injection', ['app-erp-01'], 'HTTPS', '2026-10-19', 'In Progress', 0.97, true, 'A SQL injection vulnerability in the web application allows unauthenticated access to the database and execution of arbitrary statements.', 'Apply the vendor hotfix, review the application for unauthorised web shells and rotate service credentials.'],
  ['CVE-2022-22965', 'Spring Framework data-binding RCE (Spring4Shell)', 9.8, 'Remote Code Execution', ['web-dmz-01'], 'Apache Tomcat', '2026-09-30', 'Open', 0.96, true, 'Data binding on JDK 9+ allows property manipulation that can lead to arbitrary file writes and remote code execution.', 'Upgrade Spring Framework to 5.3.18 / 5.2.20 or later and restrict the allowed binder fields.'],
  ['CVE-2021-26855', 'Exchange Server SSRF (ProxyLogon)', 9.8, 'Authentication Bypass', ['mail-gw-01'], 'HTTPS', '2026-09-18', 'Resolved', 0.97, true, 'A server-side request forgery flaw allows an unauthenticated attacker to send arbitrary HTTP requests as the Exchange server.', 'Install the March 2021 Exchange security updates and verify no web shells exist in the OWA directories.'],
  ['CVE-2021-34527', 'Windows Print Spooler RCE (PrintNightmare)', 8.8, 'Remote Code Execution', ['dc-ad-01', 'app-crm-01', 'wks-hr-014'], 'Print Spooler', '2026-10-02', 'In Progress', 0.93, true, 'The Print Spooler service improperly performs privileged file operations, allowing code execution as SYSTEM.', 'Install the July 2021 security update, or disable the Print Spooler service on servers that do not need it.'],
  ['CVE-2024-21762', 'FortiOS SSL-VPN out-of-bounds write', 9.6, 'Remote Code Execution', ['vpn-gw-01'], 'SSL-VPN', '2026-10-23', 'Open', 0.95, true, 'An out-of-bounds write in the SSL-VPN daemon allows an unauthenticated attacker to execute code using crafted HTTP requests.', 'Upgrade FortiOS to a fixed release. Disable SSL-VPN as a temporary mitigation if upgrade is not possible.'],
  ['CVE-2023-23397', 'Outlook elevation of privilege via reminder', 9.8, 'Privilege Escalation', ['wks-hr-014', 'wks-fin-031'], 'Outlook', '2026-09-26', 'Resolved', 0.9, true, 'A crafted calendar item causes the client to leak the NTLM hash of the user without any interaction.', 'Apply the March 2023 Office update and block outbound SMB (TCP 445) at the perimeter.'],
  ['CVE-2017-0144', 'SMBv1 remote code execution (EternalBlue)', 8.1, 'Remote Code Execution', ['wks-hr-014', 'app-crm-01'], 'SMB', '2026-10-09', 'Open', 0.97, true, 'SMBv1 mishandles specially crafted packets, allowing remote code execution on unpatched Windows hosts.', 'Disable SMBv1 and install MS17-010. Block SMB between user and server segments.'],
  ['CVE-2024-6387', 'OpenSSH signal handler race (regreSSHion)', 8.1, 'Remote Code Execution', ['web-dmz-01', 'wks-dev-022', 'db-fin-01'], 'SSH', '2026-10-30', 'Open', 0.41, false, 'A signal handler race condition in sshd can lead to unauthenticated remote code execution on glibc-based Linux systems.', 'Upgrade OpenSSH to 9.8p1 or set LoginGraceTime to 0 as an interim mitigation.'],
  ['CVE-2022-0847', 'Linux kernel pipe flaw (Dirty Pipe)', 7.8, 'Privilege Escalation', ['wks-dev-022', 'app-erp-01'], 'Linux kernel', '2026-09-12', 'Mitigated', 0.72, true, 'An uninitialised pipe buffer flag lets an unprivileged user overwrite data in read-only files.', 'Update the kernel to 5.16.11 / 5.15.25 / 5.10.102 or later.'],
  ['CVE-2021-3156', 'sudo heap overflow (Baron Samedit)', 7.8, 'Privilege Escalation', ['app-erp-01', 'db-fin-01', 'db-hr-01'], 'sudo', '2026-09-20', 'In Progress', 0.89, true, 'A heap-based buffer overflow in sudoedit allows any local user to gain root without authentication.', 'Upgrade sudo to 1.9.5p2 or later.'],
  ['CVE-2023-44487', 'HTTP/2 Rapid Reset denial of service', 7.5, 'Denial of Service', ['web-dmz-01', 'cloud-api-01'], 'HTTPS', '2026-10-14', 'Mitigated', 0.88, true, 'Rapid stream creation and cancellation in HTTP/2 exhausts server resources and causes large-scale outages.', 'Apply vendor patches and enforce per-connection stream-reset rate limiting.'],
  ['CVE-2019-0708', 'RDP remote code execution (BlueKeep)', 9.8, 'Remote Code Execution', ['wks-hr-014', 'wks-fin-031'], 'RDP', '2026-09-16', 'Resolved', 0.94, true, 'Pre-authentication flaw in Remote Desktop Services allows wormable remote code execution.', 'Install the May 2019 security update and enable Network Level Authentication.'],
  ['CVE-2024-4577', 'PHP-CGI argument injection', 9.8, 'Injection', ['web-dmz-01'], 'HTTPS', '2026-10-25', 'Open', 0.94, true, 'Best-fit character conversion on Windows allows argument injection and arbitrary PHP code execution.', 'Upgrade PHP to a fixed release or migrate from CGI to a FastCGI-based SAPI.'],
  ['CVE-2023-27997', 'FortiGate SSL-VPN heap overflow', 9.8, 'Remote Code Execution', ['vpn-gw-01'], 'SSL-VPN', '2026-09-28', 'In Progress', 0.93, true, 'A heap-based buffer overflow in the SSL-VPN pre-authentication path permits remote code execution.', 'Upgrade FortiOS to a fixed version and rotate VPN credentials.'],
  ['CVE-2022-1388', 'F5 BIG-IP iControl REST authentication bypass', 9.8, 'Authentication Bypass', ['cloud-api-01'], 'HTTPS management', '2026-10-07', 'Resolved', 0.96, true, 'Requests to the iControl REST interface can bypass authentication and execute system commands as root.', 'Install the fixed BIG-IP release and restrict management interface access to trusted networks.'],
  ['CVE-2018-13379', 'FortiOS SSL-VPN path traversal', 9.8, 'Information Disclosure', ['vpn-gw-01'], 'SSL-VPN', '2026-09-10', 'Resolved', 0.97, true, 'A path traversal flaw lets unauthenticated attackers download system files, including cleartext VPN credentials.', 'Upgrade FortiOS and force a credential reset for all VPN users.'],
  ['CVE-2022-26134', 'Atlassian Confluence OGNL injection', 9.8, 'Remote Code Execution', ['app-crm-01'], 'HTTPS', '2026-10-16', 'Open', 0.97, true, 'Unauthenticated OGNL injection in a Confluence Server endpoint allows arbitrary code execution.', 'Upgrade Confluence to a fixed version and restrict external access to the application.'],
  ['CVE-2023-38831', 'WinRAR archive handling code execution', 7.8, 'Remote Code Execution', ['wks-fin-031', 'wks-exec-003'], 'WinRAR', '2026-10-21', 'Open', 0.62, true, 'A crafted ZIP archive can execute arbitrary code when the user opens a benign-looking file inside it.', 'Update WinRAR to 6.23 or later through endpoint software management.'],
  ['CVE-2023-3519', 'Citrix ADC unauthenticated RCE', 9.8, 'Remote Code Execution', ['vpn-gw-01'], 'HTTPS', '2026-10-03', 'Mitigated', 0.96, true, 'Unauthenticated remote code execution when the appliance is configured as a gateway.', 'Upgrade to a fixed build and review the appliance for webshells.'],
  ['CVE-2024-3094', 'XZ Utils backdoor in liblzma', 10.0, 'Remote Code Execution', ['wks-dev-022'], 'SSH', '2026-09-24', 'Resolved', 0.64, false, 'Malicious code embedded in specific xz releases modifies sshd authentication behaviour via liblzma.', 'Downgrade to a clean xz release and rebuild affected packages from trusted sources.'],
  ['MISCONF-0192', 'SNMP community string set to default', 6.5, 'Misconfiguration', ['sw-corp-01', 'sw-dmz-01'], 'SNMP', '2026-10-12', 'Open', 0.18, false, 'Network switches accept the default SNMP community string, exposing device configuration and topology to any host on the management VLAN.', 'Migrate to SNMPv3 with authentication and privacy, and restrict polling to the monitoring server.'],
  ['MISCONF-0214', 'Direct database access from user VLAN', 7.2, 'Misconfiguration', ['db-fin-01', 'wks-fin-031'], 'Oracle 19c', '2026-10-17', 'In Progress', 0.27, false, 'A firewall rule permits the Finance workstation subnet to reach the database listener directly, bypassing the application tier.', 'Remove the direct rule and require access through the ERP application tier or a bastion host.'],
  ['MISCONF-0233', 'Unencrypted management protocol enabled', 5.3, 'Misconfiguration', ['sw-srv-01', 'scada-gw-01'], 'Telnet', '2026-10-27', 'Open', 0.1, false, 'Telnet remains enabled on infrastructure devices, transmitting credentials in cleartext.', 'Disable Telnet and enforce SSH with key-based authentication.'],
]

export const VULNERABILITIES: Vulnerability[] = ROWS.map((r, i) => {
  const [cve, title, cvss, category, assets, service, detected, status, epss, exploited, description, remediation] = r
  const notes = CATEGORY_NOTES[category] ?? {
    exploit: 'Requires access to an internal management interface. Exploitation depends on configuration and is not known to be automated.',
    impact: 'Weakens segmentation and monitoring controls, increasing the reach of any other compromise.',
  }
  const severity: Severity = cvssToSeverity(cvss)
  return {
    id: `v${String(i + 1).padStart(3, '0')}`,
    cve,
    title,
    cvss,
    severity,
    category,
    assets,
    service,
    detected,
    status,
    epss,
    exploited,
    description,
    exploitability: notes.exploit,
    impact: notes.impact,
    remediation,
  }
})

export const VULN_CATEGORIES = Array.from(new Set(VULNERABILITIES.map((v) => v.category))).sort()
export const VULN_STATUSES: RemediationStatus[] = ['Open', 'In Progress', 'Mitigated', 'Resolved']
