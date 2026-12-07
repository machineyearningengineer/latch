# Security Policy

## Reporting a Vulnerability

Do not open a public GitHub issue for security bugs. Report them privately through [GitHub Security Advisories](https://github.com/machineyearningengineer/latch/security/advisories/new).

Include steps to reproduce, the affected `latch` version (`latch --version`), and impact. We acknowledge reports within 48 hours and coordinate a fix before public disclosure.

## Supported Versions

Security fixes apply to the latest `0.x` release on `main`.

## Scope and Threat Model

`latch` protects against prompt-injected agents reading `process.env`, accidental secret leaks in logs, browser CSRF/DNS rebinding against local proxies, untrusted repository `latch.toml` manifests, OAuth refresh races, and runaway API spend.

`latch` does not defend against root access or an unsandboxed same-user debugger (`ptrace`). See [ARCHITECTURE.md](./ARCHITECTURE.md) for full details.
