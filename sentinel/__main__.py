"""Quick CLI:  python -m sentinel "http://paypa1-secure-login.xyz/verify"   (or pipe text via stdin)"""
import sys

from .graph import run_pipeline

text = " ".join(sys.argv[1:]) or sys.stdin.read()
out = run_pipeline(text)
print(out.get("report") or out.get("verdict"))
