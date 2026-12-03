"""
The one part of a sweep that authenticates to somebody else's machine.

    python engine/tests/test_third_party_safety.py
    python -m pytest engine/tests/test_third_party_safety.py

Why this exists.

A DEEP sweep can try a short list of factory logins (admin/admin, root/root …)
against SSH, FTP and HTTP Basic auth on every host it finds. That is a real
login attempt: it can trip a lockout policy and it shows up in the target's
logs. So it is never on by default, it only runs when the operator ticks the box
for that sweep, and only DEEP mode reaches it. Each of those properties is held
here, because each is one careless edit away from being gone.

No network: only the decision is exercised.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner.lan import LANScanner  # noqa: E402


def test_the_scanner_attempts_no_credentials_until_a_run_allows_it():
    # A path that reaches scan_host without going through _run_scan must not
    # inherit permission from nowhere.
    assert LANScanner(None)._sweep_credentials_allowed is False


def test_a_deep_sweep_without_the_opt_in_attempts_nothing():
    assert LANScanner.credential_check_enabled("DEEP", False) is False


def test_a_deep_sweep_with_the_opt_in_attempts_the_check():
    assert LANScanner.credential_check_enabled("DEEP", True) is True


def test_quick_and_stealth_never_attempt_credentials_even_when_asked():
    assert LANScanner.credential_check_enabled("QUICK", True) is False
    assert LANScanner.credential_check_enabled("STEALTH", True) is False


def test_only_a_real_true_opts_in():
    # The flag crosses a JSON boundary. A truthy string is not consent.
    for value in ("true", "false", 1, "yes", None, [1]):
        assert LANScanner.credential_check_enabled("DEEP", value) is False, value


def test_the_factory_list_stays_short():
    # A default-credential check, not a password guesser: a long list would
    # trip lockout policies on the machines it touches.
    assert len(LANScanner.DEFAULT_CREDS) <= 10


def _main():
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_") and callable(f)]
    failed = []
    for name, fn in tests:
        try:
            fn()
            print(f"  PASS  {name}")
        except AssertionError as e:
            failed.append(name)
            print(f"  FAIL  {name}: {e or 'assertion failed'}")
        except Exception as e:
            failed.append(name)
            print(f"  ERROR {name}: {type(e).__name__}: {e}")
    print(f"\n{len(tests) - len(failed)}/{len(tests)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(_main())
