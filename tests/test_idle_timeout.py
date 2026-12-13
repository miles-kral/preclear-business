"""Signing people out after a period without activity."""
import time
import unittest
from unittest.mock import patch

from tests import support

from app import config, idle_timeout, models
from app.auth import hash_password
from app.contact_security import _login_attempt_times

PASSWORD = "Idle-test-password-1"
COUNT = [0]


def signed_in_for_real():
    """A browser that signed in through the login page, with a real session."""
    COUNT[0] += 1
    db = support.account()["db"]
    email = f"idle{COUNT[0]}@example.com"
    # Its own organization, so these sign-ins don't change other tests' teams.
    org = support.make(db, models.Organization, name=f"Idle Co {COUNT[0]}", slug=f"idle-co-{COUNT[0]}",
                       plan="small_business", subscription_status="active", is_active=True)
    user = support.make(db, models.User, name="Ida Idle", email=email,
                        password_hash=hash_password(PASSWORD), is_active=True, is_verified=True)
    support.make(db, models.Membership, user_id=user.id, organization_id=org.id,
                 role="owner", is_active=True)
    db.commit()
    _login_attempt_times.clear()
    client = support.signed_out_client()  # no test shortcuts: the session cookie decides
    response = client.post("/login", data={"email": email, "password": PASSWORD}, headers=support.ORIGIN)
    assert response.status_code == 303 and "/login" not in response.headers["location"], response.text[:300]
    return client


class Later:
    """Moves the idle clock forward."""

    def __init__(self, seconds):
        self.patch = patch.object(idle_timeout.time, "time", return_value=time.time() + seconds)

    def __enter__(self):
        self.patch.start()

    def __exit__(self, *exc):
        self.patch.stop()


LIMIT = config.SESSION_IDLE_MINUTES * 60


class IdleTimeout(unittest.TestCase):

    def test_active_people_stay_signed_in(self):
        client = signed_in_for_real()
        with Later(LIMIT - 60):
            self.assertEqual(client.get("/dashboard").status_code, 200)
        with Later(2 * LIMIT - 120):  # active a moment ago, so the clock restarted
            self.assertEqual(client.get("/dashboard").status_code, 200)

    def test_too_long_without_activity_signs_out_and_explains(self):
        client = signed_in_for_real()
        # Everything after the pause happens at the later time: the session
        # cookie's own signature is timed, and a cookie "from the future"
        # would be refused once the fake clock went back.
        with Later(LIMIT + 60):
            response = client.get("/dashboard")
            self.assertEqual(response.headers["location"], "/login")
            page = client.get("/login").text
            self.assertIn(f"signed out after {config.SESSION_IDLE_MINUTES} minutes without", page)
            self.assertNotIn("signed out after", client.get("/login").text)  # shown once
            self.assertEqual(client.get("/dashboard").headers["location"], "/login")

    def test_the_warnings_own_checks_dont_count_as_activity(self):
        client = signed_in_for_real()
        with Later(LIMIT - 100):
            status = client.get("/session/status").json()
            client.get("/static/css/lessons.css")
        self.assertTrue(status["signed_in"])
        self.assertLessEqual(status["remaining"], 100)
        with Later(LIMIT + 30):
            self.assertFalse(client.get("/session/status").json()["signed_in"])

    def test_stay_signed_in_restarts_the_clock(self):
        client = signed_in_for_real()
        with Later(LIMIT - 30):
            client.post("/session/keepalive", headers=support.ORIGIN)
        with Later(LIMIT + 60):
            self.assertEqual(client.get("/dashboard").status_code, 200)

    def test_people_signed_in_before_this_change_get_a_fresh_start(self):
        # A session cookie made the way the old code made them: no activity time.
        import json
        from base64 import b64encode

        from itsdangerous import TimestampSigner

        client = signed_in_for_real()
        db = support.account()["db"]
        user = db.query(models.User).filter_by(email=f"idle{COUNT[0]}@example.com").one()
        membership = db.query(models.Membership).filter_by(user_id=user.id).one()
        old_session = {"user_id": user.id, "organization_id": membership.organization_id}
        cookie = TimestampSigner(config.SESSION_SECRET_KEY).sign(
            b64encode(json.dumps(old_session).encode())
        ).decode()
        client.cookies.clear()
        client.cookies.set("session", cookie)
        with Later(LIMIT * 3):
            self.assertEqual(client.get("/dashboard").status_code, 200)

    def test_signed_out_visitors_are_unaffected(self):
        client = support.signed_out_client()
        with Later(LIMIT * 3):
            self.assertEqual(client.get("/").status_code, 200)
        self.assertEqual(client.get("/session/status").json(), {"signed_in": False, "remaining": 0})


class Setting(unittest.TestCase):

    def test_the_limit_stays_within_sensible_bounds(self):
        import importlib
        import os
        for value, expected in [("1", 5), ("45", 45), ("10000", 480), ("soon", 30)]:
            with self.subTest(value=value), patch.dict(os.environ, {"SESSION_IDLE_MINUTES": value}):
                importlib.reload(config)
                self.assertEqual(config.SESSION_IDLE_MINUTES, expected)
        importlib.reload(config)

    def test_help_explains_it_with_the_real_limit(self):
        page = " ".join(support.signed_out_client().get("/help").text.split())
        self.assertIn(f"after {config.SESSION_IDLE_MINUTES} minutes without activity", page)

    def test_the_warning_is_on_every_app_page(self):
        page = support.signed_in_client().get("/dashboard").text
        self.assertIn('src="/static/js/idle.js"', page)
        self.assertNotIn('src="/static/js/idle.js"', support.signed_out_client().get("/").text)


if __name__ == "__main__":
    unittest.main()
