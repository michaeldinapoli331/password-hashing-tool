"""Tests use temporary databases and made-up passwords only."""

import sqlite3
from contextlib import closing

import bcrypt
import pytest

import password_tool as tool

GOOD = "Velvet-Otter-Sings-42"
WRONG = "Velvet-Otter-Sings-43"


@pytest.fixture
def db_path(tmp_path):
    return tmp_path / "test.db"


@pytest.fixture
def db(db_path):
    with closing(tool.open_db(db_path)) as connection:
        yield connection


def stored_hash(db, username):
    query = "SELECT password_hash FROM users WHERE username = ?"
    return db.execute(query, (username,)).fetchone()[0]


def run_cli(monkeypatch, db_path, command, username, *typed):
    """Run main() with getpass replaced by a list of typed answers."""
    answers = iter(typed)
    monkeypatch.setattr(tool.getpass, "getpass", lambda prompt: next(answers))
    return tool.main([command, username, "--db", str(db_path)])


# Hashing and verification

def test_correct_password_is_accepted(db):
    tool.register_user(db, "maya", GOOD)
    assert tool.verify_user(db, "maya", GOOD) is True


def test_wrong_password_is_rejected(db):
    tool.register_user(db, "maya", GOOD)
    assert tool.verify_user(db, "maya", WRONG) is False


def test_same_password_gives_different_hashes(db):
    tool.register_user(db, "maya", GOOD)
    tool.register_user(db, "omar", GOOD)
    assert stored_hash(db, "maya") != stored_hash(db, "omar")
    assert tool.verify_user(db, "maya", GOOD)
    assert tool.verify_user(db, "omar", GOOD)


def test_stored_and_dummy_hashes_use_cost_12(db):
    tool.register_user(db, "maya", GOOD)
    assert stored_hash(db, "maya").startswith("$2b$12$")
    assert tool.DUMMY_HASH.startswith(b"$2b$12$")


# Weak-password rules

def test_short_password_is_rejected():
    assert tool.password_problems("maya", "Zq7!Zq7!Zq7") == [
        "Password must be at least 12 characters."
    ]


def test_twelve_characters_is_accepted():
    assert tool.password_problems("maya", "Zq7!Zq7!Zq7!") == []


def test_password_containing_username_is_rejected_ignoring_case():
    assert tool.password_problems("maya", "Sunny-MAYA-River-9") == [
        "Password must not contain the username."
    ]


@pytest.mark.parametrize("password", ["passwordpassword", "PassWordPassWord"])
def test_common_password_is_rejected_ignoring_case(password):
    assert tool.password_problems("maya", password) == [
        "Password is on the common-password list."
    ]


def test_weak_password_is_not_stored(db):
    with pytest.raises(tool.RegistrationError, match="at least 12"):
        tool.register_user(db, "maya", "short")
    assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0


# 72-byte limit

def test_72_ascii_bytes_is_accepted(db):
    password = "aB3-" * 18
    assert len(password.encode("utf-8")) == 72
    tool.register_user(db, "maya", password)
    assert tool.verify_user(db, "maya", password)


def test_73_ascii_bytes_is_rejected():
    assert tool.password_problems("maya", "aB3-" * 18 + "x") == [
        "Password must be at most 72 bytes in UTF-8."
    ]


def test_limit_counts_bytes_for_non_ascii():
    at_limit = "\u00e9" * 36  # e with acute accent: 2 bytes each, 72 bytes
    over_limit = "\u00e9" * 37  # only 37 characters, but 74 bytes
    assert tool.password_problems("maya", at_limit) == []
    assert tool.password_problems("maya", over_limit) == [
        "Password must be at most 72 bytes in UTF-8."
    ]


def test_long_password_is_not_truncated_when_verifying(db):
    password = "aB3-" * 18
    tool.register_user(db, "maya", password)
    assert tool.verify_user(db, "maya", password + "extra") is False


# Usernames and storage

def test_duplicate_username_is_rejected_and_original_kept(db):
    tool.register_user(db, "maya", GOOD)
    with pytest.raises(tool.RegistrationError, match="already taken"):
        tool.register_user(db, "maya", "Another-Fine-Phrase-7")
    assert tool.verify_user(db, "maya", GOOD)


def test_unknown_user_is_checked_against_dummy_hash(db, monkeypatch):
    checked = []
    real_checkpw = bcrypt.checkpw

    def spy(password, hashed):
        checked.append(hashed)
        return real_checkpw(password, hashed)

    monkeypatch.setattr(tool.bcrypt, "checkpw", spy)
    assert tool.verify_user(db, "nobody", GOOD) is False
    assert checked == [tool.DUMMY_HASH]


def test_unknown_user_fails_even_if_dummy_hash_matches(db, monkeypatch):
    monkeypatch.setattr(tool, "DUMMY_HASH", tool.hash_password(GOOD).encode())
    assert tool.verify_user(db, "nobody", GOOD) is False


def test_sql_injection_text_is_treated_as_data(db):
    tool.register_user(db, "maya", GOOD)
    assert tool.verify_user(db, "' OR '1'='1", GOOD) is False


def test_plaintext_is_never_stored(db, db_path):
    tool.register_user(db, "maya", GOOD)
    columns = [row[1] for row in db.execute("PRAGMA table_info(users)")]
    assert columns == ["username", "password_hash"]
    # Search the raw bytes of every file SQLite wrote, not just the table.
    raw = b"".join(file.read_bytes() for file in db_path.parent.iterdir())
    assert b"maya" in raw  # Proves we searched the right data.
    assert GOOD.encode("utf-8") not in raw


# Error handling

@pytest.mark.parametrize(
    "bad_hash", ["", "not-a-hash", "$2b$12$short", "$2b$99$" + "a" * 53, b"\xff\x00"]
)
def test_malformed_hash_fails_safely(db, db_path, monkeypatch, capsys, bad_hash):
    with db:
        db.execute("INSERT INTO users VALUES (?, ?)", ("maya", bad_hash))
    assert run_cli(monkeypatch, db_path, "verify", "maya", GOOD) == 1
    assert capsys.readouterr().err.strip() == tool.LOGIN_FAILED


def test_truncated_hash_is_rejected(db):
    truncated = tool.hash_password(GOOD)[:-5]
    with db:
        db.execute("INSERT INTO users VALUES (?, ?)", ("maya", truncated))
    assert tool.verify_user(db, "maya", GOOD) is False


@pytest.mark.parametrize("username, password", [("", GOOD), ("   ", GOOD), ("maya", "")])
@pytest.mark.parametrize("command", ["register", "verify"])
def test_empty_input_is_rejected(monkeypatch, capsys, db_path, command, username, password):
    assert run_cli(monkeypatch, db_path, command, username, password, password) == 1
    assert "must not be empty" in capsys.readouterr().err


def test_corrupt_database_gives_clean_error(monkeypatch, capsys, db_path):
    db_path.write_bytes(b"this is not a sqlite database" * 50)
    assert run_cli(monkeypatch, db_path, "verify", "maya", GOOD) == 1
    assert capsys.readouterr().err.startswith("Database error.")


def test_missing_common_list_blocks_registration(monkeypatch, capsys, db_path, tmp_path):
    monkeypatch.setattr(tool, "COMMON_PASSWORDS_FILE", tmp_path / "missing.txt")
    assert run_cli(monkeypatch, db_path, "register", "maya", GOOD, GOOD) == 1
    assert "common-password list" in capsys.readouterr().err


# Command line

def test_cli_register_and_verify_never_print_the_password(monkeypatch, capsys, db_path):
    assert run_cli(monkeypatch, db_path, "register", "maya", GOOD, GOOD) == 0
    assert run_cli(monkeypatch, db_path, "verify", "maya", GOOD) == 0
    output = capsys.readouterr()
    assert GOOD not in output.out + output.err


def test_cli_mismatched_confirmation_stores_nothing(monkeypatch, db_path):
    assert run_cli(monkeypatch, db_path, "register", "maya", GOOD, WRONG) == 1
    with closing(sqlite3.connect(db_path)) as db:
        assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0


def test_cli_same_error_for_wrong_password_and_unknown_user(monkeypatch, capsys, db_path):
    run_cli(monkeypatch, db_path, "register", "maya", GOOD, GOOD)
    capsys.readouterr()
    wrong_code = run_cli(monkeypatch, db_path, "verify", "maya", WRONG)
    wrong_output = capsys.readouterr()
    unknown_code = run_cli(monkeypatch, db_path, "verify", "nobody", WRONG)
    unknown_output = capsys.readouterr()
    assert wrong_code == unknown_code == 1
    assert wrong_output == unknown_output


def test_cli_does_not_accept_password_argument(db_path):
    with pytest.raises(SystemExit):
        tool.main(["verify", "maya", GOOD, "--db", str(db_path)])
