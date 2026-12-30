#!/usr/bin/env python3
"""Static validation suite for win-node-guard (PowerShell 5.1 safety & guardrails)."""

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def check_ps1_encoding_and_syntax() -> list[str]:
    errs = []
    ps1_files = sorted(list(ROOT.glob("*.ps1")) + list((ROOT / "scripts").glob("*.ps1")))
    assert ps1_files, "no .ps1 files found"
    for p in ps1_files:
        raw = p.read_bytes()
        if p.name == "bootstrap.ps1":
            # bootstrap.ps1 is piped directly into `irm ... | iex` in PS 5.1, so it MUST be pure ASCII with NO BOM
            if raw.startswith(b"\xef\xbb\xbf"):
                errs.append("bootstrap.ps1: MUST NOT have UTF-8 BOM (breaks `irm ... | iex` before param())")
            try:
                text = raw.decode("ascii")
            except UnicodeDecodeError as exc:
                errs.append(f"bootstrap.ps1: must be pure ASCII for `irm | iex` safety ({exc})")
                continue
            if "[CmdletBinding(" in text:
                errs.append("bootstrap.ps1: MUST NOT use [CmdletBinding()] at top level (breaks `irm ... | iex`)")
        else:
            if not raw.startswith(b"\xef\xbb\xbf"):
                errs.append(f"{p.relative_to(ROOT)}: missing UTF-8 BOM (required for Windows PowerShell 5.1 Chinese text)")
            text = raw.decode("utf-8-sig")
            if "\r\n" not in text:
                errs.append(f"{p.relative_to(ROOT)}: expected CRLF line endings")
        # Ensure balanced curly braces outside strings (basic sanity check)
        opens = text.count("{")
        closes = text.count("}")
        if opens != closes:
            errs.append(f"{p.relative_to(ROOT)}: unbalanced braces {{={opens} }}={closes}")
        # Disallow PowerShell 7-only null-coalescing operator ??
        if re.search(r"\?\?", text):
            errs.append(f"{p.relative_to(ROOT)}: contains PS7-only '??' operator")
        # Disallow ambiguous Get-NetFirewallRule -DisplayName combined with -Direction/-Action in PS 5.1
        if re.search(r"Get-NetFirewallRule\b[^\r\n]*-DisplayName[^\r\n]*-(Direction|Action)\b", text):
            errs.append(f"{p.relative_to(ROOT)}: Get-NetFirewallRule cannot combine -DisplayName with -Direction/-Action in PS 5.1")
    return errs


def check_profiles() -> list[str]:
    errs = []
    required_keys = {
        "name",
        "tailscale_cidr",
        "restrict_rdp_to_tailscale",
        "restrict_ssh_to_tailscale",
        "disable_ssh_password_auth",
        "set_non_tailscale_nics_public",
        "disable_rdp_shadow",
        "disable_spooler",
        "relay_local_control_port",
        "allowed_public_tcp_ports",
    }
    for p in sorted((ROOT / "profiles").glob("*.json")):
        data = json.loads(p.read_text(encoding="utf-8"))
        missing = required_keys - set(data.keys())
        if missing:
            errs.append(f"{p.relative_to(ROOT)}: missing keys {sorted(missing)}")
        if data.get("name") == "relay-browser":
            if data.get("disable_public_ipv6") is not False:
                errs.append("relay-browser profile MUST keep public IPv6 enabled for dual-stack relay tunnels")
            if 31189 not in data.get("allowed_public_tcp_ports", []):
                errs.append("relay-browser profile MUST allow tunnel port 31189")
            if data.get("relay_local_control_port") == 31185:
                errs.append("relay-browser local control port MUST avoid 31185 (multi-port pool collision)")
    return errs


def check_guardrails_and_weights() -> list[str]:
    errs = []
    audit_txt = (ROOT / "scripts" / "audit.ps1").read_text(encoding="utf-8-sig")
    weights = [int(m.group(1)) for m in re.finditer(r'Add-Check\s+"[^"]+"\s+"[^"]+"\s+"[^"]+"\s+(\d+)\s+', audit_txt)]
    # Each check ID should contribute once; compute sum by unique check ID
    by_id: dict[str, int] = {}
    for m in re.finditer(r'Add-Check\s+"([A-Z]+-\d+)"\s+"[^"]+"\s+"[^"]+"\s+(\d+)\s+', audit_txt):
        cid, w = m.group(1), int(m.group(2))
        if cid in by_id and by_id[cid] != w:
            errs.append(f"audit.ps1: inconsistent weights for {cid}: {by_id[cid]} vs {w}")
        by_id[cid] = w
    total = sum(by_id.values())
    if total != 100:
        errs.append(f"audit.ps1: total check weights = {total}, expected 100 (checks={sorted(by_id.items())})")
    if len(by_id) != 20:
        errs.append(f"audit.ps1: expected 20 distinct checks, got {len(by_id)}")

    harden_txt = (ROOT / "scripts" / "harden.ps1").read_text(encoding="utf-8-sig")
    for must in ("Test-HasAuthorizedSshKey", "tsInfo.Online", "-t -f $sshdCfg", "ShouldProcess"):
        if must not in harden_txt:
            errs.append(f"harden.ps1: missing anti-lockout guardrail {must!r}")
    return errs


def main() -> int:
    errs = []
    errs.extend(check_ps1_encoding_and_syntax())
    errs.extend(check_profiles())
    errs.extend(check_guardrails_and_weights())
    if errs:
        for e in errs:
            print("FAIL:", e, file=sys.stderr)
        return 1
    print("ALL STATIC CHECKS PASSED (UTF-8 BOM, CRLF, PS5.1 compat, 20 checks = 100 pts, anti-lockout guardrails)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
