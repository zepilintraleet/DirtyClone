# DirtyClone — CVE-2026-43503

- Proof of concept for a local privilege escalation (linux) .
- tested on a virtual machine with kernel: 6.12.88+deb13-amd64

## Files

- `src/poc.c` — PoC - C
- `src/poc.py` — PoC - Python3
- `src/shellcode.asm` — ELF x86_64 payload, 192 bytes (`setgid(0)` + `setuid(0)` + `setgroups(0)` + `execve("/bin/sh")`)

## Use

```
gcc -O2 -o poc src/poc.c && ./poc
python3 src/poc.py
```

Requires user namespaces, `iptables-legacy` with `TEE` and xrfm/esp4.

## Sources

- https://cveawg.mitre.org/api/cve/CVE-2026-43503
