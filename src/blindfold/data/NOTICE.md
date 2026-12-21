# Word lists used by the `person` detector

Rebuilt by `scripts/build_name_lists.py`.

- `given_names.txt`: first names given to at least 1,000 babies in the US,
  1880-2017, from the Social Security Administration's baby-name records
  (public domain; read from the CC0 `babynames` R package by Hadley Wickham).
- `surnames.txt.gz`: surnames from the 1990 US Census (public domain; the
  `dist.all.last` file as shipped in the MIT-licensed `names` package by
  Trey Hunner).
- `common_words.txt`: the names above that are also everyday English words
  (SCOWL size 35), used so that "Rose Gold" or "Mark Read" isn't taken for
  a person. Made from SCOWL / ESDB, under this notice:

  Copyright 2000-2026 by Kevin Atkinson

  Permission to use, copy, modify, distribute, and sell any part of the English
  Speller Database (ESDB, previously known as SCOWLv2), or word lists
  created from it, is hereby granted without fee, provided that the above
  copyright notice appears in all copies and that both the above copyright
  notice and this notice appear in supporting documentation.  Kevin Atkinson
  makes no representations about the suitability of this database for any
  purpose.  It is provided "as is" without express or implied warranty.
