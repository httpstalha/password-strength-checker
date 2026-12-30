# Password Strength Checker

[![CI](https://github.com/httpstalha/password-strength-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/httpstalha/password-strength-checker/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12-blue)
![License](https://img.shields.io/badge/license-MIT-green)

Most people do not choose passwords — they choose memories. A name plus a
birth year, a city plus `123`, a favourite cricketer, `pakistan123`, a walk
across the keyboard. Attackers know this, so they do not guess character by
character; they guess *patterns* first. Yet most strength meters only count
characters and symbols, which is how `P@ssw0rd!` gets rated "strong".

**Password Strength Checker** analyses a password the way an attacker would:
it finds the predictable chunks inside it — dictionary words (including
leetspeak spellings like `p@k1st@n`), common passwords with Pakistan-relevant
entries, keyboard walks, sequences, repeats, dates and years, and personal
information you supply (name, city, phone fragments) — then converts what is
left into effective entropy, a 0–4 score, crack-time estimates and plain
Roman Urdu feedback on exactly what to fix.

> **Privacy first:** analysis is fully offline. The password never leaves
> your machine, is never stored and never logged. Reports only ever show a
> masked form (`p**********`), and batch results are aggregate-only.

## Features

- **Pattern-aware detection** — common-password list (500+ entries including
  `pakistan`, `karachi`, `lahore`, `cricket`, common names and faith/culture
  words), dictionary words with leetspeak normalisation, keyboard walks
  (`qwerty`, `asdf`, reversed rows), sequences (`abc`, `321`), repeated
  characters and blocks (`aaa`, `abcabc`), years and full dates, and
  personal-info tokens you provide.
- **Honest entropy** — charset entropy minus a penalty for every pattern
  found, so a long-but-predictable password scores like the short guess it
  really is, while a multi-word passphrase gets the credit it deserves.
- **0–4 score with Roman Urdu feedback** — *bohat kamzor* to *bohat mazboot*,
  with the specific weakness named and a concrete suggestion to fix it.
- **Crack-time scenarios** — expected guesses and time to crack under four
  attacker models (see table below).
- **Secure generators** — memorable passphrases from an embedded wordlist and
  random passwords, both built on Python's `secrets` module (CSPRNG).
- **Batch audit** — analyse a CSV of passwords (for example, checking a
  team's habits) and get score distribution, weakest pattern types and reuse
  percentage, without any full password appearing in the output.
- **Policy check** — minimum length + minimum score + common/personal-info
  rejection, ready to drop in front of a sign-up form.
- **Three interfaces** — FastAPI service, Streamlit dashboard and a CLI with
  a secure `getpass` prompt, plus sample data and an offline evaluation.

## How scoring works

1. **Raw entropy** assumes every character was chosen uniformly at random:
   `length × log2(charset size)`.
2. **Pattern penalties** — each detected pattern spanning *k* characters is
   credited only with the guessing work it really represents (a dictionary
   word ≈ 11–14 bits, a year ≈ 7 bits, a keyboard walk ≈ 5 bits, personal
   info ≈ 4 bits), and the over-counted difference is subtracted.
   Overlapping detections are resolved so nothing is penalised twice.
3. **Effective bits → score:** under 28 bits scores 0, then 28/38/55/80 bits
   for scores 1/2/3/4. A password that is itself a common password is capped
   at score 1, and one containing your personal info is capped hard.

That is why `pakistan123` (11 characters) scores 0 while a five-word
passphrase scores 4: length only helps when the characters are not
predictable.

## Crack-time scenarios

| Scenario | Guesses/second | What it models |
| --- | ---: | --- |
| Online, throttled | 100/hour | Login page with rate limiting / lockout |
| Online, unthrottled | 10 | Login page with no rate limit |
| Offline, slow hash | 10,000 | Leaked bcrypt/argon2 hashes |
| Offline, fast hash / GPU | 10,000,000,000 | Leaked MD5/SHA-1 hashes on a GPU rig |

Expected guesses are half the effective search space (`2^(bits−1)`); times
are estimates for education and comparison, not guarantees.

## Quick start

```bash
pip install -r requirements.txt
pip install -e .

# Analyse one password (secure prompt — nothing in shell history)
password-strength-checker analyze

# Include personal tokens an attacker might know about you
password-strength-checker analyze --user-input "Your Name" --user-input "YourCity"

# Generate a strong passphrase / random password
password-strength-checker generate
password-strength-checker generate --type password --length 20

# Batch-audit a CSV with a `password` column (aggregate output only)
password-strength-checker batch --input data/sample_passwords.csv

# Write a fresh fake sample CSV
password-strength-checker sample --output data/sample_passwords.csv
```

Example output:

```text
Password (masked): p**********
Score: 0/4 (Very weak)  length=11  effective_bits=8.0
Patterns found: common_password
Crack time (offline fast hash / GPU): less than a second
- Yeh sab se aam passwords mein se hai — attacker sab se pehle yahi try karta hai.
* Lambai barhaein: 4-5 random alfaaz ki passphrase banaein...
Password ki taqat: 0/4 (bohat kamzor) — lambai 11 characters, effective entropy 8 bits.
```

## API

```bash
uvicorn passcheck.api:app --reload
```

| Endpoint | Description |
| --- | --- |
| `GET /health` | Service status and privacy note |
| `POST /analyze` | Full report for one password (`password`, optional `user_inputs`) |
| `POST /analyze/batch` | Aggregate stats for a list of passwords (masked output) |
| `POST /generate/passphrase` | Random passphrase plus its analysis |
| `POST /generate/password` | Random password plus its analysis |
| `GET /policy-check` | Describe the default policy |
| `POST /policy-check` | Test a password against length/score policy |

```bash
curl -X POST localhost:8000/analyze \
  -H 'Content-Type: application/json' \
  -d '{"password": "pakistan123", "user_inputs": ["Karachi"]}'
```

Run the API locally or on a trusted network only — even though nothing is
logged or stored, passwords should not travel to a server you do not control.

## Dashboard

```bash
streamlit run app.py
```

Type a password (masked input) to see the score meter, crack times, patterns
found and Roman Urdu feedback, or use the generator tab for a passphrase or
random password.

## Docker

```bash
docker compose up --build
# API:       http://localhost:8000/docs
# Dashboard: http://localhost:8501
```

## Privacy

- No network calls anywhere in the package; wordlists are embedded.
- Passwords are analysed in memory only — never stored, logged or echoed.
  Reports, API responses and batch output contain masked forms only.
- The CLI prompts with `getpass` by default so secrets stay out of shell
  history; `--password` exists for scripting but is not recommended.
- Sample data in `data/` is entirely fake.

## Limitations

- The embedded common-password and dictionary lists are small (hundreds of
  entries) compared with real breach corpora (hundreds of millions). A
  password can score well here and still appear in a known leak — pair this
  with a breach-lookup service where that matters, and never reuse passwords.
- Entropy and crack times are educational estimates based on simplified
  attacker models; real attackers use targeted wordlists, mangling rules and
  personal data that no offline checker can fully model.
- Roman Urdu and regional-language words are covered only partially.

## Project structure

```text
password-strength-checker/
├── app.py                  # Streamlit dashboard
├── data/                   # Fake sample passwords CSV
├── eval/run_eval.py        # Weak must score <=1, strong >=3
├── scripts/check_data.py   # Sample data + wordlist validation
├── src/passcheck/
│   ├── analyzer.py         # Full report orchestration + policy check
│   ├── api.py              # FastAPI service
│   ├── batch.py            # Aggregate batch stats (masked)
│   ├── cli.py              # argparse CLI (analyze/batch/generate/sample)
│   ├── config.py           # Environment-based settings
│   ├── cracktime.py        # Guesses + crack-time scenarios
│   ├── dataio.py           # CSV read/write
│   ├── entropy.py          # Charset entropy minus pattern penalties
│   ├── messages.py         # Roman Urdu summary
│   ├── models.py           # Dataclasses + masking
│   ├── patterns.py         # Dictionary/leet/keyboard/sequence/date/personal detectors
│   ├── sample.py           # Fake sample dataset generator
│   ├── schemas.py          # Pydantic schemas
│   ├── scoring.py          # 0-4 score, labels, feedback
│   ├── suggestions.py      # Improvement tips + secrets-based generators
│   └── wordlists.py        # Embedded common/dictionary/passphrase lists
└── tests/                  # pytest suite
```

## Testing

```bash
python -m pytest -q
python eval/run_eval.py
python scripts/check_data.py
```

## License

MIT — see [LICENSE](LICENSE).
