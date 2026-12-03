"""CLI runner to test PQC // SCAN against one or more domains from the terminal."""

from __future__ import annotations

import sys
from pqc_probe import ScanValidationError, scan_domain_live


def main() -> None:
    domains = sys.argv[1:] or [
        "cloudflare.com",
        "google.com",
        "anthropic.com",
        "openai.com",
        "apple.com",
        "microsoft.com",
        "amazon.com",
        "oracle.com",
        "github.com",
        "stripe.com",
    ]
    print(f"{'DOMAIN':<18} {'GRADE':<6} {'GROUP':<22} {'CNSA-1024':<11} {'EDGE':<22} {'RTT'}")
    print("-" * 92)
    for dom in domains:
        try:
            res = scan_domain_live(dom)
            hs = res["handshake"]
            cnsa = "YES" if res["supports_mlkem1024"] else "no"
            print(
                f"{res['domain']:<18} {res['grade']:<6} "
                f"{hs['group'] + ' (' + hs['codepoint'] + ')':<22} "
                f"{cnsa:<11} {res['edge']['provider'][:20]:<22} {hs['total_ms']}ms"
            )
        except ScanValidationError as exc:
            print(f"{dom:<18} ERR    {exc}")


if __name__ == "__main__":
    main()
