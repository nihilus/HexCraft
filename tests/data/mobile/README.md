# Mobile fixtures

`voicemail.db` is synthetic: `make_voicemail.py` builds it with python3's
sqlite3 module (page size 512) from the documented `voicemail`/`map`
schema — three voicemails (one live, one trashed with a 2001-epoch
`trashed_date`, one senderless on a second line) and two `map` rows.
Regenerate with `python3 make_voicemail.py` in this directory. The
Instagram shards are inline JSON strings in `tests/mobile.rs`.
