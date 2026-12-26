import pytest

from server.risk import Activity, assess


@pytest.mark.parametrize(
    "failures, level",
    [(1, "LOW"), (2, "MEDIUM"), (4, "MEDIUM"), (5, "HIGH"), (50, "HIGH")],
)
def test_failures_from_one_address(failures, level):
    activity = Activity(failures, failures, frozenset({"deploy"}))
    assert assess(activity)[1] == level


def test_one_typo_as_root_is_low():
    assert assess(Activity(1, 1, frozenset({"root"})))[1] == "LOW"


def test_combined_signs_are_critical():
    names = frozenset({"root", "test", "oracle"})
    score, level, reasons = assess(Activity(6, 6, names, servers=2))
    assert (score, level) == (100, "CRITICAL")
    assert "Attacked 2 servers" in reasons


def test_slow_attack_is_high():
    activity = Activity(1, 20, frozenset({"deploy"}))
    assert assess(activity)[1] == "HIGH"


def test_login_after_failures_is_critical():
    activity = Activity(5, 5, frozenset({"deploy"}), login_after_failures=True)
    score, level, reasons = assess(activity)
    assert (score, level) == (100, "CRITICAL")
    assert reasons[0].startswith("Logged in")
