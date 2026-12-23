import type { Asset, Link } from '../../src/types'

/**
 * Representative network segment used across Topology, Attack Paths and the Simulation Lab.
 * DEMO DATA: synthetic assets — not discovered from a real environment.
 */
export const ASSETS: Asset[] = [
  { id: 'inet', hostname: 'internet-edge', ip: 'Untrusted', type: 'external', segment: 'External', os: 'n/a', risk: 62, impact: 1, vulns: 0, services: ['BGP'], critical: false, owner: 'ISP', x: 0, y: 330 },
  { id: 'fw-edge-01', hostname: 'fw-edge-01', ip: '10.0.0.1', type: 'firewall', segment: 'Perimeter', os: 'PAN-OS 10.2.8', risk: 58, impact: 9, vulns: 6, services: ['SSH', 'HTTPS', 'GlobalProtect'], critical: false, owner: 'NetSec', x: 270, y: 330 },
  { id: 'sw-dmz-01', hostname: 'sw-dmz-01', ip: '10.0.10.2', type: 'switch', segment: 'DMZ', os: 'Cisco IOS XE 17.6', risk: 41, impact: 4, vulns: 3, services: ['SSH', 'SNMP'], critical: false, owner: 'NetOps', x: 540, y: 110 },
  { id: 'rtr-core-01', hostname: 'rtr-core-01', ip: '10.0.0.2', type: 'router', segment: 'Core', os: 'Cisco IOS XE 17.9', risk: 47, impact: 9, vulns: 4, services: ['SSH', 'BGP', 'OSPF'], critical: false, owner: 'NetOps', x: 540, y: 420 },
  { id: 'web-dmz-01', hostname: 'web-dmz-01', ip: '172.16.10.11', type: 'server', segment: 'DMZ', os: 'Ubuntu 20.04', risk: 82, impact: 5, vulns: 14, services: ['HTTPS', 'Apache Tomcat', 'SSH'], critical: false, owner: 'Web Platform', x: 810, y: 0 },
  { id: 'vpn-gw-01', hostname: 'vpn-gw-01', ip: '172.16.10.5', type: 'server', segment: 'DMZ', os: 'FortiOS 7.2', risk: 76, impact: 7, vulns: 9, services: ['SSL-VPN', 'HTTPS'], critical: false, owner: 'NetSec', x: 810, y: 110 },
  { id: 'mail-gw-01', hostname: 'mail-gw-01', ip: '172.16.10.20', type: 'server', segment: 'DMZ', os: 'Exchange 2019', risk: 69, impact: 6, vulns: 8, services: ['SMTP', 'HTTPS', 'IMAP'], critical: false, owner: 'IT Services', x: 810, y: 220 },
  { id: 'sw-corp-01', hostname: 'sw-corp-01', ip: '10.0.20.2', type: 'switch', segment: 'Corporate LAN', os: 'Cisco IOS 15.2', risk: 38, impact: 4, vulns: 2, services: ['SSH', 'SNMP'], critical: false, owner: 'NetOps', x: 810, y: 380 },
  { id: 'sw-srv-01', hostname: 'sw-srv-01', ip: '10.0.30.2', type: 'switch', segment: 'Server Farm', os: 'Cisco NX-OS 9.3', risk: 29, impact: 5, vulns: 1, services: ['SSH'], critical: false, owner: 'NetOps', x: 810, y: 640 },
  { id: 'wks-hr-014', hostname: 'wks-hr-014', ip: '10.0.20.44', type: 'workstation', segment: 'Corporate LAN', os: 'Windows 10 22H2', risk: 64, impact: 2, vulns: 7, services: ['SMB', 'RDP'], critical: false, owner: 'Human Resources', x: 1080, y: 270 },
  { id: 'wks-dev-022', hostname: 'wks-dev-022', ip: '10.0.20.61', type: 'workstation', segment: 'Corporate LAN', os: 'Ubuntu 22.04', risk: 52, impact: 3, vulns: 5, services: ['SSH', 'Docker'], critical: false, owner: 'Engineering', x: 1080, y: 350 },
  { id: 'wks-fin-031', hostname: 'wks-fin-031', ip: '10.0.20.78', type: 'workstation', segment: 'Corporate LAN', os: 'Windows 11 23H2', risk: 33, impact: 4, vulns: 3, services: ['SMB', 'RDP'], critical: false, owner: 'Finance', x: 1080, y: 430 },
  { id: 'wks-exec-003', hostname: 'wks-exec-003', ip: '10.0.20.90', type: 'workstation', segment: 'Corporate LAN', os: 'macOS 14', risk: 21, impact: 6, vulns: 1, services: ['SSH'], critical: false, owner: 'Executive Office', x: 1080, y: 510 },
  { id: 'app-erp-01', hostname: 'app-erp-01', ip: '10.0.30.11', type: 'server', segment: 'Server Farm', os: 'RHEL 8.8', risk: 71, impact: 8, vulns: 11, services: ['HTTPS', 'SAP RFC', 'SSH'], critical: false, owner: 'Finance IT', x: 1080, y: 610 },
  { id: 'app-crm-01', hostname: 'app-crm-01', ip: '10.0.30.14', type: 'server', segment: 'Server Farm', os: 'Windows Server 2019', risk: 57, impact: 6, vulns: 8, services: ['HTTPS', 'IIS', 'WinRM'], critical: false, owner: 'Sales Ops', x: 1080, y: 690 },
  { id: 'dc-ad-01', hostname: 'dc-ad-01', ip: '10.0.30.5', type: 'critical', segment: 'Server Farm', os: 'Windows Server 2016', risk: 79, impact: 10, vulns: 6, services: ['LDAP', 'Kerberos', 'SMB'], critical: true, owner: 'IT Infrastructure', x: 1080, y: 770 },
  { id: 'scada-gw-01', hostname: 'ot-gw-01', ip: '10.0.40.2', type: 'critical', segment: 'Operational Tech', os: 'Embedded Linux', risk: 44, impact: 10, vulns: 3, services: ['Modbus/TCP', 'HTTPS'], critical: true, owner: 'Facilities OT', x: 1080, y: 850 },
  { id: 'db-fin-01', hostname: 'db-fin-01', ip: '10.0.31.10', type: 'database', segment: 'Data Tier', os: 'Oracle Linux 8', risk: 73, impact: 10, vulns: 5, services: ['Oracle 19c', 'SSH'], critical: true, owner: 'Finance IT', x: 1350, y: 560 },
  { id: 'db-hr-01', hostname: 'db-hr-01', ip: '10.0.31.12', type: 'database', segment: 'Data Tier', os: 'Ubuntu 22.04', risk: 36, impact: 9, vulns: 2, services: ['PostgreSQL 14'], critical: true, owner: 'HR Systems', x: 1350, y: 660 },
  { id: 'cloud-api-01', hostname: 'cloud-api-gw', ip: '52.14.0.0/24', type: 'cloud', segment: 'Cloud (VPC)', os: 'Managed', risk: 48, impact: 6, vulns: 4, services: ['HTTPS', 'OAuth2'], critical: false, owner: 'Cloud Platform', x: 540, y: 700 },
  { id: 'cloud-s3-01', hostname: 'cloud-backup-01', ip: '52.14.8.0/24', type: 'cloud', segment: 'Cloud (VPC)', os: 'Managed', risk: 26, impact: 7, vulns: 1, services: ['S3 API'], critical: false, owner: 'Cloud Platform', x: 1350, y: 770 },
]

export const LINKS: Link[] = [
  { id: 'l1', source: 'inet', target: 'fw-edge-01', encrypted: false },
  { id: 'l2', source: 'fw-edge-01', target: 'sw-dmz-01', encrypted: true },
  { id: 'l3', source: 'fw-edge-01', target: 'rtr-core-01', encrypted: true },
  { id: 'l4', source: 'sw-dmz-01', target: 'web-dmz-01', encrypted: false },
  { id: 'l5', source: 'sw-dmz-01', target: 'vpn-gw-01', encrypted: false },
  { id: 'l6', source: 'sw-dmz-01', target: 'mail-gw-01', encrypted: false },
  { id: 'l7', source: 'rtr-core-01', target: 'sw-corp-01', encrypted: true },
  { id: 'l8', source: 'rtr-core-01', target: 'sw-srv-01', encrypted: true },
  { id: 'l9', source: 'rtr-core-01', target: 'cloud-api-01', encrypted: true, label: 'IPsec' },
  { id: 'l10', source: 'sw-corp-01', target: 'wks-hr-014', encrypted: false },
  { id: 'l11', source: 'sw-corp-01', target: 'wks-dev-022', encrypted: false },
  { id: 'l12', source: 'sw-corp-01', target: 'wks-fin-031', encrypted: false },
  { id: 'l13', source: 'sw-corp-01', target: 'wks-exec-003', encrypted: false },
  { id: 'l14', source: 'sw-srv-01', target: 'app-erp-01', encrypted: true },
  { id: 'l15', source: 'sw-srv-01', target: 'app-crm-01', encrypted: true },
  { id: 'l16', source: 'sw-srv-01', target: 'dc-ad-01', encrypted: true },
  { id: 'l17', source: 'sw-srv-01', target: 'scada-gw-01', encrypted: true },
  { id: 'l18', source: 'app-erp-01', target: 'db-fin-01', encrypted: true, label: 'TLS' },
  { id: 'l19', source: 'app-erp-01', target: 'db-hr-01', encrypted: true, label: 'TLS' },
  { id: 'l20', source: 'app-crm-01', target: 'db-hr-01', encrypted: true, label: 'TLS' },
  { id: 'l21', source: 'app-erp-01', target: 'cloud-s3-01', encrypted: true, label: 'HTTPS' },
  // trust relationships that create lateral movement opportunities
  { id: 'l22', source: 'vpn-gw-01', target: 'sw-corp-01', encrypted: false, label: 'VPN pool' },
  { id: 'l23', source: 'web-dmz-01', target: 'app-crm-01', encrypted: false, label: 'API' },
  { id: 'l24', source: 'wks-dev-022', target: 'dc-ad-01', encrypted: false, label: 'Admin' },
  { id: 'l25', source: 'wks-fin-031', target: 'db-fin-01', encrypted: false, label: 'Direct SQL' },
  { id: 'l26', source: 'cloud-api-01', target: 'app-crm-01', encrypted: true, label: 'Service' },
]

export const ASSET_BY_ID: Record<string, Asset> = Object.fromEntries(ASSETS.map((a) => [a.id, a]))

export const DEVICE_LABEL: Record<string, string> = {
  external: 'External',
  firewall: 'Firewall',
  router: 'Router',
  switch: 'Switch',
  workstation: 'Workstation',
  server: 'Server',
  database: 'Database',
  cloud: 'Cloud',
  critical: 'Critical Infrastructure',
}

export const DEMO_NOTE = 'Demo dataset · synthetic network, not a live environment'
