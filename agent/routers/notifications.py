"""Notification channels."""

from fastapi import APIRouter

from agent.core.state import get_notifier

router = APIRouter(tags=["notifications"])


@router.post("/v1/notifications/test")
def test_notifications():
    """Test all configured notification channels (WhatsApp, Discord, Teams, Email)."""
    notifier = get_notifier()
    results = notifier.test_all_channels()
    return {"channels": notifier.active_channels, "results": results}


@router.get("/v1/notifications/channels")
def list_notification_channels():
    """List currently configured notification channels."""
    return {"channels": get_notifier().active_channels}
