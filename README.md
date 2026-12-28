# Password Hashing Tool

A small Python command-line tool that registers users and verifies their passwords. Passwords are hashed with bcrypt, and only the username and hash are stored in a local SQLite database.

It also:

- Rejects passwords that are under 12 characters, contain the username, or appear in a small common-password list.
- Rejects passwords over 72 bytes, because bcrypt cannot use more than that. It never silently truncates.
- Shows the same error for a wrong password and an unknown username.

## Setup (PowerShell)

Requires Python 3.10 or newer.

```powershell
git clone https://github.com/michaeldinapoli331/password-hashing-tool.git
cd password-hashing-tool
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Usage

```powershell
.\.venv\Scripts\python.exe password_tool.py register maya
.\.venv\Scripts\python.exe password_tool.py verify maya
```

The tool prompts for the password and hides what you type. Users are saved in `users.db` in the current folder. Use `--db other.db` to choose a different file. The exit code is 0 on success and 1 on failure.

## Security design

### How salting stops rainbow tables

A rainbow table is a precomputed lookup from hashes back to passwords. It only works if the same password always produces the same hash. `bcrypt.gensalt()` creates a new random salt for every user, so the same password gives a different hash each time. An attacker would need a separate table for every salt, which is not practical. The salt is not secret and is stored inside the bcrypt hash string.

Salting does not stop an attacker from guessing passwords one user at a time. The slow hash and the weak-password checks help with that.

### Why bcrypt is slow on purpose

Fast hashes such as SHA-256 let an attacker with a stolen database try huge numbers of guesses per second. bcrypt repeats its work 2^cost times. This project uses cost 12, which is 4,096 rounds. That delay is small for one login but expensive across millions of guesses. Raising the cost by 1 doubles the work.

### How timing leaks are reduced

- `bcrypt.checkpw` compares hashes in constant time. A normal `==` can stop at the first difference.
- If a username does not exist, the password is still checked against a dummy hash of the same cost. Without this, unknown usernames would fail almost instantly and reveal which accounts exist.

This reduces timing differences but does not prove there are none. A malformed stored hash, for example, fails faster than a normal one.

## Running the tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

To run the tests and regenerate `results.txt`:

```powershell
.\.venv\Scripts\python.exe generate_results.py
```

## Results summary

From [results.txt](results.txt), generated on Windows with Python 3.11.9 and bcrypt 5.1.0:

| Check | Result |
| --- | --- |
| Tests | 37 passed |
| Same password, two users | Two different hashes, both verify |
| Average time, existing user with wrong password | 213.3 ms |
| Average time, unknown user | 214.1 ms |

Each average covers 20 failed logins on one computer, so exact times will vary.

## Limitations

- This is a learning project and is not production-ready.
- There is no rate limiting, account lockout, or multi-factor authentication (MFA).
- `register` says when a username is taken, so it can reveal that an account exists.
- The common-password list is very small. A real system should check a large breached-password list.
- Usernames are case-sensitive, so `maya` and `Maya` are different users.
- The database file is not encrypted.

## How AI was used

This project was built with Claude Code, which wrote the code, tests, and documentation from my requirements.

After it was built, I read through all the project files, registered my own test users, tried some of these behaviors by hand, and ran the pytest suite, which covers all of them:

- **Passwords:** the correct password is accepted, a wrong one is rejected, two users with the same password get different hashes, and the plaintext password is never stored.
- **Weak passwords:** passwords under 12 characters, containing the username, or on the common-password list are rejected. The last two ignore case.
- **72-byte limit:** exactly 72 bytes is accepted and 73 bytes is rejected.
- **Users and errors:** duplicate usernames and empty input are rejected, an unknown username gives the same error as a wrong password, and malformed hashes and database errors fail cleanly without a stack trace.

I did not change the generated code.
