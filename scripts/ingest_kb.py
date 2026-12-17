"""Build the vector DB (Chroma). Run once:  python -m scripts.ingest_kb --attack
 - always ingests data/kb/*.md
 - with --attack also downloads MITRE ATT&CK Enterprise (free, public STIX JSON) and ingests every technique."""
import argparse
import re
from pathlib import Path

from sentinel import config, rag

ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"


def chunk_markdown(path: Path):
    text = path.read_text(encoding="utf-8")
    for i, sec in enumerate(re.split(r"\n(?=## )", text)):
        sec = sec.strip()
        if len(sec) > 40:
            yield f"{path.stem}-{i}", sec[:1500], {"source": path.name}


def parse_attack(objects: list):
    for o in objects:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if not ext:
            continue
        tactics = ", ".join(p["phase_name"] for p in o.get("kill_chain_phases", []))
        desc = re.sub(r"\(Citation:[^)]*\)", "", o.get("description", ""))
        desc = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", desc).replace("\n", " ")[:1000]
        yield (f"attack-{ext['external_id']}", f"{ext['external_id']} {o['name']} (tactics: {tactics}). {desc}",
               {"source": f"MITRE ATT&CK {ext['external_id']}"})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--attack", action="store_true", help="also ingest MITRE ATT&CK techniques (~800 docs)")
    args = ap.parse_args()
    ids, docs, metas = [], [], []
    for md in sorted((config.ROOT / "data" / "kb").glob("*.md")):
        for i, d, m in chunk_markdown(md):
            ids.append(i), docs.append(d), metas.append(m)
    if args.attack:
        import requests
        print("Downloading MITRE ATT&CK ...")
        objs = requests.get(ATTACK_URL, timeout=120).json()["objects"]
        for i, d, m in parse_attack(objs):
            ids.append(i), docs.append(d), metas.append(m)
    print(f"Embedding {len(ids)} chunks into {config.CHROMA_DIR} (first run downloads a small embedding model) ...")
    print("Collection size:", rag.upsert(ids, docs, metas))


if __name__ == "__main__":
    main()
