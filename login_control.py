import getpass
import hashlib
import hmac
import json
import os
import time
from datetime import datetime, timezone

USERS_FILE = "users.json"
LOG_FILE = "login_attempts.log"
MAX_FAILED_ATTEMPTS = 3
LOCK_DURATION_SECONDS = 300  # 5 minutes
PBKDF2_ITERATIONS = 600_000


def now_ts() -> float:
    return time.time()


def iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def hash_password(password: str, salt: bytes | None = None, iterations: int = PBKDF2_ITERATIONS) -> dict:
    if salt is None:
        salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return {
        "salt": salt.hex(),
        "hash": digest.hex(),
        "iterations": iterations,
    }


def verify_password(password: str, record: dict) -> bool:
    salt = bytes.fromhex(record["salt"])
    expected_digest = bytes.fromhex(record["hash"])
    iterations = int(record.get("iterations", PBKDF2_ITERATIONS))
    computed_digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(computed_digest, expected_digest)


def load_users(path: str = USERS_FILE) -> dict:
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_users(users: dict, path: str = USERS_FILE) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(users, f, indent=2)


def log_attempt(username: str, outcome: str, detail: str, log_path: str = LOG_FILE) -> None:
    line = f"{iso_now()} | user={username} | {outcome} | {detail}\n"
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(line)


def format_duration(seconds: float) -> str:
    total_sec = max(1, int(round(seconds)))
    mins, secs = divmod(total_sec, 60)
    if mins > 0:
        return f"{mins}m {secs}s"
    return f"{secs}s"


def register_user(username: str, password: str, users_path: str = USERS_FILE) -> tuple[bool, str]:
    username = username.strip()
    if not username or not password:
        return False, "Username and password cannot be empty."

    users = load_users(users_path)
    if username in users:
        return False, "User already exists."

    users[username] = {
        "auth": hash_password(password),
        "failed_attempts": 0,
        "locked_until": None,
    }
    save_users(users, users_path)
    return True, f"User '{username}' registered with a salted PBKDF2-HMAC-SHA256 hash."


def attempt_login(
    username: str,
    password: str,
    users_path: str = USERS_FILE,
    log_path: str = LOG_FILE,
    current_time: float | None = None,
) -> tuple[bool, str]:
    username_clean = username.strip()
    ts = now_ts() if current_time is None else current_time
    users = load_users(users_path)
    user = users.get(username_clean)

    # Check active lock first if user exists
    if user is not None and user.get("locked_until") is not None:
        remaining = user["locked_until"] - ts
        if remaining > 0:
            msg = (
                f"Account locked due to too many failed attempts. "
                f"Lock duration: 5 minutes. Time remaining: {format_duration(remaining)}."
            )
            log_attempt(username_clean or "<empty>", "FAILURE", f"locked ({format_duration(remaining)} remaining)", log_path)
            return False, msg
        else:
            # Lock period has expired; clear lock and reset counter
            user["locked_until"] = None
            user["failed_attempts"] = 0

    # Verify credentials (generic message for unknown user OR wrong password)
    is_valid = user is not None and verify_password(password, user["auth"])

    if is_valid:
        user["failed_attempts"] = 0
        user["locked_until"] = None
        save_users(users, users_path)
        msg = f"Login successful. Welcome, {username_clean}!"
        log_attempt(username_clean, "SUCCESS", "authenticated; counter reset", log_path)
        return True, msg

    # Invalid username or wrong password
    if user is not None:
        user["failed_attempts"] = int(user.get("failed_attempts", 0)) + 1
        if user["failed_attempts"] >= MAX_FAILED_ATTEMPTS:
            user["locked_until"] = ts + LOCK_DURATION_SECONDS
            user["failed_attempts"] = 0
            save_users(users, users_path)
            msg = (
                "Invalid username or password. "
                "Too many failed attempts: account is now locked for 5 minutes (300 seconds)."
            )
            log_attempt(username_clean, "FAILURE", "wrong password; 5-minute lock triggered", log_path)
            return False, msg
        save_users(users, users_path)

    log_attempt(username_clean or "<empty>", "FAILURE", "invalid credentials", log_path)
    return False, "Invalid username or password."


def cli_menu() -> None:
    while True:
        print("\n=== Login Attempt Control System ===")
        print("1. Register user")
        print("2. Login")
        print("3. Exit")
        choice = input("Select an option (1-3): ").strip()

        if choice == "1":
            u = input("New username: ").strip()
            p = getpass.getpass("New password: ")
            _, msg = register_user(u, p)
            print(msg)
        elif choice == "2":
            u = input("Username: ").strip()
            p = getpass.getpass("Password: ")
            _, msg = attempt_login(u, p)
            print(msg)
        elif choice == "3":
            print("Exiting.")
            break
        else:
            print("Invalid choice.")


if __name__ == "__main__":
    cli_menu()