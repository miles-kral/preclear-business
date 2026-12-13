"""Webhook for the forwarding address: Resend calls it when an email arrives."""
import logging

import resend
from fastapi import APIRouter, BackgroundTasks, Request
from fastapi.responses import JSONResponse

from app import config
from app.services import inbound_email

router = APIRouter()

logger = logging.getLogger("uvicorn.error")

WEBHOOK_PATH = "/inbound/resend"


@router.post(WEBHOOK_PATH)
async def receive_email(request: Request, background: BackgroundTasks):
    # Off until both settings are in place.
    if not config.RESEND_WEBHOOK_SECRET or not config.INBOUND_EMAIL_ADDRESS:
        return JSONResponse({"error": "not found"}, status_code=404)

    body = await request.body()
    if len(body) > 256 * 1024:  # the webhook carries only metadata
        return JSONResponse({"error": "too large"}, status_code=413)

    try:
        event = resend.Webhooks.verify({
            "payload": body.decode("utf-8"),
            "headers": {
                "id": request.headers.get("svix-id", ""),
                "timestamp": request.headers.get("svix-timestamp", ""),
                "signature": request.headers.get("svix-signature", ""),
            },
            "webhook_secret": config.RESEND_WEBHOOK_SECRET,
        })
    except (ValueError, UnicodeDecodeError) as error:
        logger.warning("INBOUND_EMAIL webhook refused: %s", error)
        return JSONResponse({"error": "invalid signature"}, status_code=400)

    if event.get("type") != "email.received":
        return {"ok": True}

    email_id = (event.get("data") or {}).get("email_id")
    if email_id:
        # Answer Resend right away; the check runs after the response.
        background.add_task(inbound_email.process_in_background, str(email_id))

    return {"ok": True}
