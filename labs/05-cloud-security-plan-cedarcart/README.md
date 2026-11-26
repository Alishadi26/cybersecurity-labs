# Lab 05: Cloud Security Plan for "CedarCart"

**CedarCart** is a fictional small online store moving to the cloud. This lab builds the plan for securing it.

## Architecture (target)
```
 Users ──HTTPS──▶ CDN + WAF ──▶ Load balancer ──▶ Web/app servers (private subnet)
                                                     │
                                                     ├──▶ Database (private subnet, encrypted)
                                                     └──▶ Object storage (product images, backups)
```

## 1. Threat model (STRIDE)
| Threat | Example against CedarCart | Control |
|---|---|---|
| **S**poofing | Stolen admin password | MFA for every admin, SSO, no shared accounts |
| **T**ampering | Price changed in the checkout request | Server-side validation, signed sessions |
| **R**epudiation | "I never placed that order" | Centralized, tamper-evident audit logs |
| **I**nformation disclosure | Public storage bucket leaks customer data | Block public access, encryption, least privilege |
| **D**enial of service | Bot flood during a sale | CDN, WAF rate limiting, autoscaling |
| **E**levation of privilege | SQL injection → database admin | Parameterized queries, WAF rules, low-privilege DB user |

## 2. Identity & access
- Principle of **least privilege**: roles per job (developer, support, finance), no root-account use
- **MFA** enforced, access keys rotated every 90 days, an alert on any root login

## 3. Network
- Web tier in a public subnet behind the load balancer only; app and DB in **private subnets**
- Security groups: DB accepts traffic **only** from the app tier on 5432/3306
- Admin access through a bastion / SSM, never SSH open to `0.0.0.0/0`

## 4. Data protection
| Data | At rest | In transit |
|---|---|---|
| Customer PII | Encrypted (KMS-managed keys) | TLS 1.2+ |
| Passwords | **bcrypt / Argon2** hashes, never reversible | TLS |
| Payment cards | **Not stored**: handled by a PCI-DSS payment provider | TLS |
| Backups | Encrypted, kept in another region, restores tested monthly | TLS |

## 5. Monitoring & response
- Cloud audit logs plus a SIEM; alerts on failed-login spikes, IAM changes and public-bucket changes
- File integrity monitoring on servers (see [`tools/file_integrity_monitor.py`](../../tools/file_integrity_monitor.py))
- Incident response runbook: **detect → contain → eradicate → recover → lessons learned**

## 6. Compliance checklist
- [ ] PCI-DSS scope minimized by outsourcing card handling
- [ ] Privacy policy and data retention periods defined
- [ ] Yearly penetration test and quarterly vulnerability scans

## My notes
> Add your own analysis and decisions here.
