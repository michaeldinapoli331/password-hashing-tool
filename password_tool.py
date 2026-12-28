"""Register and verify users with bcrypt-hashed passwords stored in SQLite."""

import argparse
import getpass
import secrets
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

import bcrypt

COST = 12  # 2**12 = 4096 rounds. Each +1 doubles the work for us and for an attacker.
MIN_CHARS = 12
MAX_BYTES = 72  # bcrypt cannot use more input than this.
COMMON_PASSWORDS_FILE = Path(__file__).with_name("common_passwords.txt")
DEFAULT_DB = "users.db"

# One message for both cases, so the text never reveals which usernames exist.
LOGIN_FAILED = "Invalid username or password."

# Hash of a random value nobody knows. Unknown usernames are checked against it
# so they cost the same bcrypt work as real ones. Making it here with COST means
# the two costs cannot drift apart.
DUMMY_HASH = bcrypt.hashpw(secrets.token_hex(32).encode(), bcrypt.gensalt(COST))


class RegistrationError(Exception):
    """Registration was refused. The message is safe to show to the user."""


def open_db(path):
    """Open the database, creating the users table on first use."""
    db = sqlite3.connect(path)
    try:
        # PRIMARY KEY makes the database itself reject duplicate usernames.
        db.execute(
            "CREATE TABLE IF NOT EXISTS users "
            "(username TEXT PRIMARY KEY NOT NULL, password_hash TEXT NOT NULL)"
        )
    except sqlite3.Error:
        db.close()
        raise
    return db


def load_common_passwords():
    """Return the common-password list as a set of case-folded strings."""
    lines = COMMON_PASSWORDS_FILE.read_text(encoding="utf-8").splitlines()
    return {line.strip().casefold() for line in lines if line.strip()}


def password_problems(username, password):
    """Return every reason the password is unacceptable (empty list = OK)."""
    problems = []
    if len(password) < MIN_CHARS:
        problems.append(f"Password must be at least {MIN_CHARS} characters.")
    if username.casefold() in password.casefold():
        problems.append("Password must not contain the username.")
    if password.casefold() in load_common_passwords():
        problems.append("Password is on the common-password list.")
    try:
        # Count bytes, not characters: one emoji is 4 bytes in UTF-8.
        # Reject instead of truncating. Otherwise two long passwords that share
        # their first 72 bytes would both unlock the same account.
        if len(password.encode("utf-8")) > MAX_BYTES:
            problems.append(f"Password must be at most {MAX_BYTES} bytes in UTF-8.")
    except UnicodeEncodeError:
        problems.append("Password contains characters that cannot be encoded.")
    return problems


def hash_password(password):
    """Hash a password with bcrypt and a new random salt."""
    # The salt and cost are stored inside the hash string, so no salt column is needed.
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(COST)).decode("ascii")


def register_user(db, username, password):
    """Store a new user, or raise RegistrationError with the reason."""
    if not username or not password:
        raise RegistrationError("Username and password must not be empty.")
    problems = password_problems(username, password)
    if problems:
        raise RegistrationError("\n".join(problems))
    try:
        with db:  # Commits on success, rolls back on error.
            # The ? placeholders keep input as data, which prevents SQL injection.
            db.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, hash_password(password)),
            )
    except sqlite3.IntegrityError:
        raise RegistrationError("That username is already taken.") from None


def verify_user(db, username, password):
    """Return True only if the user exists and the password matches."""
    row = db.execute(
        "SELECT password_hash FROM users WHERE username = ?", (username,)
    ).fetchone()
    stored_hash = str(row[0]).encode("utf-8") if row else DUMMY_HASH
    try:
        # checkpw re-hashes the password with the stored salt and compares in
        # constant time. Using == could stop at the first different byte.
        matches = bcrypt.checkpw(password.encode("utf-8"), stored_hash)
    except ValueError:
        # Malformed stored hash, password over 72 bytes, or unencodable text.
        # Fail closed: anything we cannot check is a failed login.
        return False
    return matches and row is not None


def main(argv=None):
    """Run the command line and return an exit code (0 = success)."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["register", "verify"])
    parser.add_argument("username")
    parser.add_argument("--db", default=DEFAULT_DB, help="database file (default: %(default)s)")
    args = parser.parse_args(argv)
    username = args.username.strip()

    try:
        # getpass hides typing. A password passed as an argument would be saved
        # in shell history and visible in the process list.
        password = getpass.getpass("Password: ")
        if not username or not password:
            print("Username and password must not be empty.", file=sys.stderr)
            return 1

        with closing(open_db(args.db)) as db:
            if args.command == "register":
                if getpass.getpass("Confirm password: ") != password:
                    print("Passwords do not match.", file=sys.stderr)
                    return 1
                register_user(db, username, password)
                print("User registered.")
                return 0
            if verify_user(db, username, password):
                print("Password verified.")
                return 0
            print(LOGIN_FAILED, file=sys.stderr)
    except RegistrationError as error:
        print(error, file=sys.stderr)
    except sqlite3.Error:
        # Keep details out of the output: they can expose paths or schema.
        print("Database error. Check that the database file is valid.", file=sys.stderr)
    except OSError:
        print("Could not read the common-password list.", file=sys.stderr)
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
