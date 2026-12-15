import os
import tempfile
from login_control import LOCK_DURATION_SECONDS, attempt_login, register_user


def run_tests() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        users_file = os.path.join(tmpdir, "users.json")
        log_file = os.path.join(tmpdir, "login_attempts.log")
        t0 = 1_700_000_000.0

        ok, _ = register_user("alice", "CorrectPass123!", users_file)
        assert ok

        # 1. Identical error message for unknown user vs wrong password
        _, unknown_msg = attempt_login("nonexistent_user", "AnyPass", users_file, log_file, current_time=t0)
        _, wrong_msg_1 = attempt_login("alice", "Wrong1", users_file, log_file, current_time=t0 + 1)
        assert unknown_msg == wrong_msg_1 == "Invalid username or password."

        # 2. Two more wrong attempts -> 3rd wrong attempt triggers 5-minute lock
        _, wrong_msg_2 = attempt_login("alice", "Wrong2", users_file, log_file, current_time=t0 + 2)
        ok_3, lock_msg = attempt_login("alice", "Wrong3", users_file, log_file, current_time=t0 + 3)
        assert not ok_3 and "5 minutes" in lock_msg

        # 3. Correct password is refused while locked (e.g., 2 minutes later)
        ok_locked, locked_reply = attempt_login(
            "alice", "CorrectPass123!", users_file, log_file, current_time=t0 + 120
        )
        assert not ok_locked and "locked" in locked_reply.lower()

        # 4. Login works after the 5-minute (300s) lock ends
        ok_after, after_msg = attempt_login(
            "alice", "CorrectPass123!", users_file, log_file, current_time=t0 + LOCK_DURATION_SECONDS + 5
        )
        assert ok_after and "successful" in after_msg.lower()

        # 5. Verify log file contains entries
        with open(log_file, "r", encoding="utf-8") as f:
            logs = f.read().strip().splitlines()
        assert len(logs) == 6

        print("ALL TESTS PASSED!")
        print("\nSample Log Entries:")
        for entry in logs:
            print(" ", entry)


if __name__ == "__main__":
    run_tests()