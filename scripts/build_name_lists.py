"""Rebuild the word lists in src/blindfold/data/ used by the person detector.

Sources (download them yourself, then pass their paths):
  --ssa      CSV of name,total_births (US Social Security baby names, 1880-2017,
             public domain; e.g. exported from the CC0 `babynames` R package)
  --census   dist.all.last from the 1990 US Census surname list (public domain)
  --scowl    data/scowl-pre.txt from the SCOWL / ESDB word list (see data/NOTICE.md)

    python scripts/build_name_lists.py --ssa ssa.csv --census dist.all.last --scowl scowl-pre.txt
"""

from __future__ import annotations

import argparse
import csv
import gzip
import re
import unicodedata
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "src" / "blindfold" / "data"
MIN_BIRTHS = 1000  # given names used for at least 1,000 babies
COMMON_LEVEL = 35  # SCOWL size 35: everyday English words


def fold(s: str) -> str:
    s = unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z]", "", s.lower())


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ssa", required=True)
    ap.add_argument("--census", required=True)
    ap.add_argument("--scowl", required=True)
    a = ap.parse_args()

    given = sorted({fold(n) for n, k in csv.reader(open(a.ssa, encoding="utf-8")) if int(k) >= MIN_BIRTHS} - {""})
    surnames = sorted({fold(line.split()[0]) for line in open(a.census, encoding="utf-8") if line.strip()} - {""})
    level: dict[str, int] = {}
    for line in open(a.scowl, encoding="utf-8"):
        m = re.match(r"^(\d+) .*?: ([^ <]+)", line)
        if m and m.group(2).isascii() and m.group(2).isalpha() and m.group(2).islower():
            level[m.group(2)] = min(level.get(m.group(2), 99), int(m.group(1)))
    names = set(given) | set(surnames)
    common = sorted(w for w, n in level.items() if n <= COMMON_LEVEL and w in names)

    OUT.mkdir(exist_ok=True)
    (OUT / "given_names.txt").write_text("\n".join(given) + "\n", encoding="ascii")
    with gzip.open(OUT / "surnames.txt.gz", "wt", encoding="ascii", compresslevel=9) as f:
        f.write("\n".join(surnames) + "\n")
    (OUT / "common_words.txt").write_text("\n".join(common) + "\n", encoding="ascii")
    print(f"given {len(given)}, surnames {len(surnames)}, common {len(common)}")


if __name__ == "__main__":
    main()
