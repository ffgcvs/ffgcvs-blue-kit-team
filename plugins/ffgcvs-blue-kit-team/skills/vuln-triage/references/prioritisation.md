# Prioritisation

Combine three inputs. Never rely on CVSS alone: most high-CVSS vulnerabilities are never exploited,
and some medium ones are exploited at scale.

## 1. Severity: CVSS

- Prefer the vendor's or NVD's CVSS v4.0 vector when present; fall back to v3.1.
- Read the vector, not only the score. The parts that matter most for triage:
  - **AV** (attack vector): N network, A adjacent, L local, P physical.
  - **PR** (privileges required) and **UI** (user interaction).
  - **AT** (v4 attack requirements) / **AC** (v3.1 attack complexity).
  - Impact on confidentiality, integrity and availability.
- Re-score with environmental context if the deployment differs from the default (for example a
  network-vector bug on a service bound to localhost only is effectively local).

| CVSS | Band |
|---|---|
| 9.0-10.0 | Critical |
| 7.0-8.9 | High |
| 4.0-6.9 | Medium |
| 0.1-3.9 | Low |

## 2. Likelihood of exploitation

| Signal | Source | How to read it |
|---|---|---|
| CISA KEV | `known_exploited_vulnerabilities.json` | In KEV = exploited in the wild. Treat as the strongest signal. |
| EPSS | FIRST EPSS API | Probability of exploitation activity in the next 30 days. Use the percentile for ranking. Rough guide: ≥ 0.1 (10%) or ≥ 95th percentile is high; 0.01-0.1 moderate; < 0.01 low. EPSS changes daily, so record the date. |
| Public exploit | Vendor advisory, GitHub, Exploit-DB references in NVD | A weaponised public exploit raises likelihood even without KEV listing. Note it; do not download or run it. |
| Vendor statement | Advisory | "Exploited in limited targeted attacks" counts as active exploitation. |

## 3. Context

- **Exposure**: internet-facing > partner/VPN-reachable > internal > localhost only.
- **Asset criticality**: production with customer data or identity/auth roles > internal business
  tools > dev/test.
- **Automatable**: can an attacker exploit it at scale without interaction (unauthenticated,
  network, no UI)?
- **Technical impact**: total (full control of the component) vs partial.
- **Compensating controls**: WAF rule, segmentation, EDR, feature disabled.

## SSVC-style decision

Adapted from CISA's Stakeholder-Specific Vulnerability Categorization. Walk the tree top-down.

1. **Exploitation**: Active (KEV or vendor-confirmed) / PoC (public exploit or EPSS high) / None.
2. **Exposure**: Open (internet or broad) / Controlled (internal, authenticated) / Small (localhost, isolated).
3. **Automatable**: Yes / No.
4. **Impact on mission**: High (critical prod, sensitive data) / Medium / Low.

| Decision | Typical conditions | Suggested timeline |
|---|---|---|
| **Act** | Active exploitation and Open exposure; or Active + High impact; or PoC + Open + Automatable + High impact | Mitigate within 24-72 h; fix as an emergency change |
| **Attend** | Active with Controlled exposure; PoC with Open exposure; High impact with Automatable | Fix within 7-14 days; mitigate now if the fix is slower |
| **Track\*** | PoC with Controlled/Small exposure; None + Open + High impact | Fix in the next regular patch cycle (≤ 30 days); watch for KEV/EPSS changes |
| **Track** | None, Small exposure, or not reachable | Normal maintenance (≤ 90 days) or accept with a recorded rationale |

Timelines are suggestions. If the user's organisation has its own SLAs, use those instead and say so.

Always write one or two sentences explaining the decision, for example: *"Attend: CVSS 8.1 but
requires authentication; EPSS 0.4% (62nd percentile), not in KEV; service is internal-only behind
SSO. Upgrade in the next sprint."*
