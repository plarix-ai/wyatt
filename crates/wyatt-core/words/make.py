#!/usr/bin/env python3
"""Makes words.txt and names.txt again.

    make.py SCOWL_FINAL_DIR CENSUS_DIR

SCOWL_FINAL_DIR is `final/` of the SCOWL release 2020.12.07 (wordlist.aspell.net).
CENSUS_DIR holds dist.all.last, dist.female.first and dist.male.first of the US Census
1990 surnames (www2.census.gov/topics/genealogy/1990surnames, public domain).
Both are downloaded data: they are only read here, never run.

words.txt: the words a private text may show, sorted. SCOWL size 35 or less, American and
  common English, lowercase ASCII only, plus the short list below.
names.txt: the words of words.txt that are also a common first or last name. Written with a
  capital, they stay hidden. The words below are never in it.
"""

import re
import sys
from pathlib import Path

SIZES = (10, 20, 35)
FIRST, LAST = 1000, 2000  # how many of the most common names count

OWN = """
monday tuesday wednesday thursday friday saturday sunday mon tue wed thu fri sat sun
january february march april may june july august september october november december
jan feb mar apr jun jul aug sep sept oct nov dec
usd eur gbp try chf jpy cny cad aud inr rub
from to subject re fwd cc bcc http https www com org net html
i mr mrs ms dr ok pm etc inc ltd id url best regards
website browser username spam backup laptop laptops online login
""".split()


def main(scowl, census):
    words = set()
    for kind in ("english-words", "american-words"):
        for size in SIZES:
            text = (Path(scowl) / f"{kind}.{size}").read_text(encoding="latin-1")
            words.update(w for w in text.split() if re.fullmatch(r"[a-z]+", w))
    # A lone letter spells anything, one per line.
    words = {w for w in words if len(w) > 1 or w == "a"} | set(OWN)

    names = set()
    for file, count in (("dist.female.first", FIRST), ("dist.male.first", FIRST), ("dist.all.last", LAST)):
        rows = (Path(census) / file).read_text(encoding="ascii").splitlines()
        names.update(row.split()[0].lower() for row in rows[:count])
    here = Path(__file__).parent
    (here / "words.txt").write_text("".join(f"{w}\n" for w in sorted(words)))
    (here / "names.txt").write_text("".join(f"{w}\n" for w in sorted((words & names) - set(OWN))))


if __name__ == "__main__":
    main(*sys.argv[1:])
