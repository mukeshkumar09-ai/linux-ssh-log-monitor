"""Risk scoring. Plain functions with no database, so the rules are easy to test."""

from dataclasses import dataclass

LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
WINDOW_MINUTES = 10
HIGH_FAILURES = 5
SLOW_FAILURES = 20
PRIVILEGED = {"root", "admin", "administrator"}


@dataclass
class Activity:
    """What one IP address has done recently."""

    recent_failures: int = 0        # in the last 10 minutes
    day_failures: int = 0           # in the last 24 hours
    usernames: frozenset = frozenset()
    servers: int = 1
    past_incidents: int = 0         # earlier HIGH or CRITICAL ones, last 30 days
    login_after_failures: bool = False


def level_for(score):
    if score >= 80:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 20:
        return "MEDIUM"
    return "LOW"


def assess(activity):
    """Return (score from 0 to 100, level, reasons in plain words)."""
    a = activity
    score = 0
    reasons = []

    if a.recent_failures:
        score += min(a.recent_failures * 10, 60)
        reasons.append(
            f"{a.recent_failures} failed login{'s' if a.recent_failures > 1 else ''} "
            f"in {WINDOW_MINUTES} minutes"
        )
    if a.day_failures >= SLOW_FAILURES and a.recent_failures < HIGH_FAILURES:
        score += 50
        reasons.append(f"Slow attack: {a.day_failures} failed logins in 24 hours")

    # The next signs only matter once there is a pattern, not a single typo.
    if a.day_failures >= 3:
        if len(a.usernames) >= 3:
            score += 15
            reasons.append(f"Tried {len(a.usernames)} different usernames")
        targeted = sorted(PRIVILEGED & {name.lower() for name in a.usernames})
        if targeted:
            score += 10
            reasons.append("Targeted admin accounts: " + ", ".join(targeted))
        if a.servers >= 2:
            score += 15
            reasons.append(f"Attacked {a.servers} servers")
        if a.past_incidents:
            score += 15
            reasons.append(f"Repeat offender: {a.past_incidents} earlier "
                f"attack{'s' if a.past_incidents > 1 else ''}")

    if a.login_after_failures:
        score = 100
        reasons.insert(0, "Logged in successfully after repeated failures")

    score = min(score, 100)
    return score, level_for(score), reasons
