# Verification methods by class

Non-intrusive methods come first in every section. A proof-of-condition is listed only where it
adds real value, and always under the rules in SKILL.md step 3 (non-production, benign, plan shown
to the user first).

## Dependency / library CVEs (SCA findings)

1. **Presence and version**
   - Lockfiles are authoritative: `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`,
     `poetry.lock`, `requirements*.txt` (pinned), `Pipfile.lock`, `go.sum`, `Cargo.lock`,
     `Gemfile.lock`, `composer.lock`, `pom.xml` / `gradle.lockfile`.
   - Container images: `syft <image> -o table`, `grype <image>`, `trivy image <image>`.
   - Repos: `osv-scanner -r .`, `trivy fs .`.
   - Is it a dev-only or test-only dependency that never ships? (`devDependencies`, test scope.)
2. **Backports**: for OS packages, check the distro tracker (Debian security tracker, Ubuntu CVE
   tracker, Red Hat CVE pages). `dpkg -l`, `rpm -q --changelog <pkg> | grep CVE-` show whether a fix
   was backported without an upstream version bump.
3. **Reachability**
   - Find the vulnerable symbol from the advisory or fix commit (function, class, option).
   - Search the codebase for imports and calls: `grep -rn "<symbol>"`, or language-aware tools
     (`go` has `govulncheck` with call-graph reachability; for JS/Python use import search plus
     manual tracing).
   - Check that the input reaching it can be influenced by an attacker (request body, headers,
     uploaded files, queue messages).
   - Transitive dependency: is the vulnerable path used by the direct dependency in the way the
     app uses it?
4. **Proof-of-condition** (rarely needed): run the upstream project's own regression test for the
   fix against the pinned version in a local checkout.

## Web application findings (DAST, pentest, bug bounty)

1. Reproduce from the report's request/response evidence in **staging**: replay the exact request
   with the reporter's benign marker (for example a reflected string, a canary value, a timing
   delay of a few seconds).
2. Read the handler code for the endpoint: validation, encoding, parameterisation, authorisation
   checks.
3. Classes and the benign evidence that settles them:

| Class | Non-intrusive evidence | Benign proof-of-condition (staging only) |
|---|---|---|
| XSS | Unencoded sink in template/code | Inert marker string reflected unencoded in the HTML context; no script that does anything beyond showing it rendered |
| SQL injection | String concatenation into queries; no parameterisation | Boolean or short time-based difference on a test record; never read or modify real tables |
| SSRF | Server fetches user-supplied URLs without allowlist | Request to a listener the user controls (for example a local netcat or request bin they own) showing the server-side fetch |
| IDOR / broken access control | Missing ownership check in handler | Two test accounts the user created; account A reads a test object of account B |
| Path traversal / LFI | Unsanitised path join | Read a planted canary file in the staging container |
| Deserialisation / RCE classes | Vulnerable library + untrusted input reaches it | Prefer code evidence only. If needed, a marker that proves reachability (for example a benign class lookup or log line), never command execution |
| Auth / session | Config and code review (token lifetime, signature verification, MFA bypass paths) | Test accounts only |

## Misconfiguration and infrastructure

- **TLS/SSH/service config**: read the config files; `openssl s_client`, `ssh -Q`, `nmap --script`
  safe-category scripts against the user's own staging host.
- **Exposed admin interfaces / ports**: compare listening sockets (`ss -tlnp`) and security group /
  firewall rules with what should be exposed.
- **Default or weak credentials**: check config and secret stores; do not attempt logins on
  production systems.
- **Network appliances / VPNs (frequent KEV entries)**: confirm model and firmware version from the
  admin UI or `show version` output; compare with vendor advisory; check vendor-published
  indicators-of-compromise scripts (many vendors ship an integrity checker). Treat a match with KEV
  as Act regardless of other factors.

## Cloud configuration

- Use read-only APIs and policy review: IAM policies, bucket/container ACLs, security groups,
  public IP assignments, key policies.
- Tools: `prowler`, `scoutsuite`, `checkov` / `tfsec` for infrastructure-as-code. All read-only.

## Exposed secrets

- Confirm the secret is real (format, issuing service) without using it to access anything.
- Check whether it is still valid only through the issuing service's own safe validation route if
  one exists (for example a token-introspection endpoint the user controls); otherwise treat it as
  valid.
- Remediation is always: revoke and rotate first, then purge from history (`git filter-repo`), then
  check the issuing service's access logs for use.

## Evidence to capture for every check

- Command or file inspected, with the relevant line or output excerpt.
- Timestamp and environment.
- For proof-of-condition: steps, observed result, expected patched result, state restored (yes/no).
