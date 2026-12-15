# Login Attempt Control System

A Python authentication and account-lockout utility that stores salted password hashes using `PBKDF2-HMAC-SHA256`, verifies digests with `hmac.compare_digest`, enforces a 5-minute lock after 3 failed attempts, prevents username enumeration, and logs every login attempt.

---

## Security & Control Rules

1. **Salted Password Hashing (`PBKDF2-HMAC-SHA256`):** Passwords are never stored in plain text. Each user gets a random 16-byte salt (`os.urandom(16)`) and a key derived over `600,000` iterations with SHA-256, compared using `hmac.compare_digest` to prevent timing attacks.
2. **Account Lockout (3 Wrong Attempts = 5 Minutes):** After 3 consecutive failed attempts, the account is locked for **5 minutes (300 seconds)** and displays how long the lock lasts.
3. **Counter Reset on Success:** A successful login resets `failed_attempts` to `0` and clears any expired lock.
4. **Anti-Enumeration Error Handling:** Both unknown usernames and wrong passwords return the exact same message (`Invalid username or password.`) so attackers cannot determine whether an account exists.
5. **Audit Logging:** Every attempt is appended to `login_attempts.log` with a UTC timestamp, username, outcome (`SUCCESS`/`FAILURE`), and reason.

---

## How to Run

1. Ensure **Python 3.10+** is installed.
2. Run the interactive CLI:
   ```bash
   python login_control.py