#!/usr/bin/env python3
"""Build the synthetic voicemail.db sample from the documented schema.

The schema is the one iLEAPP's voicemail artifact reads (table `voicemail`
with `date` as Unix seconds, `trashed_date` as seconds since 2001-01-01,
plus the newer `receiver`/`label` columns and a `map` table of
`label` -> `account`): three rows (one live, one trashed, one with no
sender on the second line) and two map rows. Page size 512, like the
`sms.db` fixture in tests/mobile.rs.
"""
import pathlib
import sqlite3

here = pathlib.Path(__file__).resolve().parent
path = here / "voicemail.db"
path.unlink(missing_ok=True)
db = sqlite3.connect(path)
db.execute("PRAGMA page_size=512")
db.execute(
    "CREATE TABLE voicemail (ROWID INTEGER PRIMARY KEY AUTOINCREMENT, "
    "remote_uid INTEGER, date INTEGER, token TEXT, sender TEXT, "
    "callback_num TEXT, duration INTEGER, expiration INTEGER, "
    "trashed_date INTEGER, flags INTEGER, receiver TEXT, label TEXT, "
    "uuid TEXT)"
)
db.execute(
    "INSERT INTO voicemail VALUES "
    "(1, 9001, 1705314600, 'Complete', '+15551234567', '+15551234567', 42, 0, "
    "0, 3, '+31612345678', 'line1', '11111111-2222-3333-4444-555555555555'), "
    "(2, 9002, 1705314660, 'Complete', '+442071234567', NULL, 7, 0, "
    "727007520, 67, '+31612345678', 'line1', '22222222-3333-4444-5555-666666666666'), "
    "(3, NULL, 1705314780, NULL, NULL, NULL, 0, NULL, 0, 75, NULL, 'line2', NULL)"
)
db.execute("CREATE TABLE map (ROWID INTEGER PRIMARY KEY, account TEXT, label TEXT)")
db.execute(
    "INSERT INTO map VALUES "
    "(1, '8914800000000000001', 'line1'), (2, '8914800000000000002', 'line2')"
)
db.commit()
db.close()
print(path, path.stat().st_size)
