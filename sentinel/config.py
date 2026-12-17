"""Central configuration, read from environment variables / .env."""
import os
from pathlib import Path

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:  # optional (not needed in CI)
    pass

ROOT = Path(__file__).resolve().parent.parent
LLM_BASE_URL = os.getenv("LLM_BASE_URL", "https://api.groq.com/openai/v1")
LLM_API_KEY = os.getenv("LLM_API_KEY", "")
LLM_MODEL = os.getenv("LLM_MODEL", "llama-3.3-70b-versatile")
JUDGE_MODEL = os.getenv("JUDGE_MODEL", LLM_MODEL)
URLHAUS_AUTH_KEY = os.getenv("URLHAUS_AUTH_KEY", "")
CHROMA_DIR = os.getenv("CHROMA_DIR", str(ROOT / "chroma_db"))
TRACE_FILE = Path(os.getenv("TRACE_FILE", str(ROOT / "runs" / "traces.jsonl")))
RESULTS_DIR = ROOT / "results"
