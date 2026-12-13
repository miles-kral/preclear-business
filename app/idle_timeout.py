"""Signs people out after a period without activity.

The session cookie already ends after 8 hours. This adds an idle limit:
each request from a signed-in person records the time, and a request that
comes after more than SESSION_IDLE_MINUTES clears the sign-in. The page they
asked for then sends them to the login page, which explains what happened.
"""
import time

from starlette.middleware.base import BaseHTTPMiddleware

from app import config

# Requests that aren't the person doing something: page assets, the
# warning's own status checks, and webhooks.
NOT_ACTIVITY = ("/static", "/session/status", "/inbound/", "/favicon")

SIGNED_OUT_FLAG = "signed_out_idle"


def idle_seconds() -> int:
    return config.SESSION_IDLE_MINUTES * 60


class IdleTimeoutMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        session = request.session
        if session.get("user_id"):
            now = int(time.time())
            last = session.get("last_activity")
            if last is not None and now - int(last) > idle_seconds():
                session.clear()
                session[SIGNED_OUT_FLAG] = True
            elif last is None or not request.url.path.startswith(NOT_ACTIVITY):
                session["last_activity"] = now

        response = await call_next(request)

        # Signing in happens inside the request, so start the clock as it ends.
        if session.get("user_id") and "last_activity" not in session:
            session["last_activity"] = int(time.time())
        return response
