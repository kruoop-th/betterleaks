# One-off: derive the betterleaks flavour of the Thai pack from the gitleaks
# flavour so regexes/IDs/descriptions stay byte-identical. Usage:
#   python3 scripts/thai_to_betterleaks.py ../gitleaks/config/thai.toml > config/thai.toml
import sys, tomllib
src = open(sys.argv[1]).read()
cfg = tomllib.loads(src)
header = [l for l in src.splitlines() if l.startswith("#")]
head = []
for l in header:
    if not l.startswith("# ───") or not head: head.append(l.replace("gitleaks flavour", "betterleaks flavour"))
    else: head.append(l); break
out = ["\n".join(head).replace("identical to the betterleaks", "identical to the gitleaks").replace("gitleaks dir", "betterleaks fs").replace("in code (detect/thai.go)", "by the rule's Expr filter"), ""]
if "title" in cfg: out.append(f'title = "{cfg["title"].replace("gitleaks", "betterleaks")}"\n')
if "extend" in cfg: out.append("[extend]\nuseDefault = true\n")
# betterleaks requires a confidence on every default rule. Distinctive prefixes
# or checksums are high; keyword-anchored verified formats medium; formats we
# could not verify from public docs low.
CONFIDENCE = {"omise-secret-key": "high", "omise-public-key": "high", "thai-national-id": "high",
              "line-channel-secret": "medium", "line-channel-access-token": "medium",
              "line-notify-token": "medium", "2c2p-secret-key": "medium",
              "thai-bank-account": "medium", "thai-mobile-number": "medium"}
CHECKSUM = '''let d = map(split(replace(replace(finding["secret"], "-", ""), " ", ""), ""), int(#));
len(d) != 13 || (11 - reduce(0..11, #acc + d[#] * (13 - #), 0) % 11) % 10 != d[12]'''
for r in cfg["rules"]:
    conds = []
    if "entropy" in r: conds.append(f'entropy(finding["secret"]) <= {r["entropy"]}')
    for a in r.get("allowlists", []):
        tgt = "match" if a.get("regexTarget") == "match" else "secret"
        pats = ", ".join(f"`{p}`" for p in a["regexes"])
        conds.append(f'matchesAny(finding["{tgt}"], [{pats}])')
    if r["id"] == "thai-national-id": conds.append(CHECKSUM)
    out.append("[[rules]]")
    out.append(f'id = "{r["id"]}"')
    out.append(f'description = "{r["description"]}"')
    out.append(f"regex = '''{r['regex']}'''")
    out.append(f'confidence = "{CONFIDENCE.get(r["id"], "low")}"')
    if r["id"] == "thai-generic-secret": out.append("specificity = -60")
    if r.get("keywords"): out.append("keywords = [" + ", ".join(f'"{k}"' for k in r["keywords"]) + "]")
    out.append("tags = [" + ", ".join(f'"{t}"' for t in r["tags"]) + "]")
    if conds: out.append("filter = '''\n" + "\n|| ".join(f"({c})" if "\n" not in c else f"(\n{c}\n)" for c in conds) + "\n'''")
    out.append("")
print("\n".join(out))
