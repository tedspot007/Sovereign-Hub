"""Compare the landing page's in-browser scorer with the Python backend."""
import json
import sys

from backend.analyst.conviction import ConvictionInputs, score_conviction

data = json.load(open(sys.argv[1]))
for i, c in enumerate(data["cases"]):
    py = score_conviction(ConvictionInputs.from_dict(c["signals"])).to_dict()
    if py != c["card"]:
        for k in py:
            if py[k] != c["card"].get(k):
                print("MISMATCH case", i, k, "\n py:", json.dumps(py[k])[:600], "\n js:", json.dumps(c["card"].get(k))[:600])
        sys.exit(1)
print(f"landing scorer: {len(data['cases'])} scorecards byte-identical to Python (incl. both hashes)")
print(f"feed approval rate: {data['approved']}/{data['total']}")
print("vault ok:", data["chain_ok"], "| tampered blocks [content, link]:", data["tamper"]["blocks"], "| chain ok after tamper:", data["tamper"]["ok"])
print("veto codes:", data["codes"])
print("tamper stages:", data["stages"])
