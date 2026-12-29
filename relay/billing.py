"""Device quota helpers for the open-source self-hosted relay.

Self-hosted relay quotas are configured via environment variables:
- FREE_MAX_DEVICES (default 1, up to 100)
- FREE_MAX_AI_GRANTS (default 1, or 2x FREE_MAX_DEVICES when set, up to 200)
- DEVICE_SWITCH_COOLDOWN_SECONDS (default 3600, 0 disables cooldown)

The open-source self-hosted relay has no paid tiers.
"""
import os

FREE_MAX_DEVICES = 1


def get_free_max_devices() -> int:
    raw = os.environ.get("FREE_MAX_DEVICES", "").strip()
    if raw.isdigit():
        return max(1, min(100, int(raw)))
    return FREE_MAX_DEVICES


def get_free_max_ai_grants() -> int:
    """AI grants per free account. FREE_MAX_AI_GRANTS wins; otherwise 2 per phone when FREE_MAX_DEVICES is set, else 1."""
    raw = os.environ.get("FREE_MAX_AI_GRANTS", "").strip()
    if raw.isdigit():
        return max(1, min(200, int(raw)))
    if os.environ.get("FREE_MAX_DEVICES", "").strip().isdigit():
        return get_free_max_devices() * 2
    return 1


def get_device_switch_cooldown_seconds() -> int:
    """Wait after switching or removing an active phone (default 1 hour; 0 turns it off)."""
    raw = os.environ.get("DEVICE_SWITCH_COOLDOWN_SECONDS", "").strip()
    if raw.isdigit():
        return min(7 * 86400, int(raw))
    return 3600


def effective_max_devices(plan: str, subscription_expires_at: int,
                          extra_devices: int = 0, now: int | None = None) -> int:
    # Self-hosted relay: no paid plans. Every account gets FREE_MAX_DEVICES, whatever the plan column says.
    return get_free_max_devices()


def effective_max_ai_grants(plan: str, subscription_expires_at: int,
                            extra_devices: int = 0, now: int | None = None) -> int:
    # Self-hosted relay: no paid plans. Every account gets FREE_MAX_AI_GRANTS, whatever the plan column says.
    return get_free_max_ai_grants()
