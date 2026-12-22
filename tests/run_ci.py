"""Run the complete integration suite and report every skipped test."""

import os
from pathlib import Path
import sys
import unittest


class CIResult(unittest.TextTestResult):
    passed = 0

    def addSuccess(self, test):
        super().addSuccess(test)
        self.passed += 1


def main():
    if not os.getenv("DATABASE_URL"):
        print("DATABASE_URL is required for CI to run the PostgreSQL integration tests.", file=sys.stderr)
        return 1

    suite = unittest.defaultTestLoader.discover(str(Path(__file__).resolve().parent))
    result = unittest.TextTestRunner(verbosity=2, resultclass=CIResult).run(suite)
    missing_reasons = False
    for test, reason in result.skipped:
        if reason.strip():
            print(f"Skipped {test.id()} — {reason}")
        else:
            print(f"Missing skip reason for {test.id()}", file=sys.stderr)
            missing_reasons = True
    print(f"Skipped: {len(result.skipped)}; expected failures: {len(result.expectedFailures)}")
    if os.getenv("PM_CI_REQUIRE_ALL_TESTS") == "true" and (result.skipped or result.expectedFailures):
        print("Stable publication requires zero skips and zero expected failures.", file=sys.stderr)
        return 1
    if not result.passed:
        print("CI did not pass any tests.", file=sys.stderr)
        return 1
    return 0 if result.wasSuccessful() and not missing_reasons else 1


if __name__ == "__main__":
    sys.exit(main())
