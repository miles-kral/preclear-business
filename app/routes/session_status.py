"""What the in-app sign-out warning asks the server."""
import time

from fastapi import APIRouter, Request

from app.idle_timeout import idle_seconds

router = APIRouter()


@router.get("/session/status")
def session_status(request: Request):
    # Not counted as activity, so checking never keeps anyone signed in.
    session = request.session
    if not session.get("user_id"):
        return {"signed_in": False, "remaining": 0}
    last = int(session.get("last_activity") or time.time())
    return {
        "signed_in": True,
        "remaining": max(idle_seconds() - (int(time.time()) - last), 0),
        "limit": idle_seconds(),
    }


@router.post("/session/keepalive")
def keep_alive(request: Request):
    # The request itself counts as activity; there's nothing else to do.
    return {"signed_in": bool(request.session.get("user_id"))}
