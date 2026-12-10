"""
Privacy-first PostHog telemetry helper for the Glassgate ONNX firewall sidecar.
Captures only non-sensitive operational metadata (model load, inspection counts,
flagged boolean, latency_ms). Never transmits prompt text, questions, or PII.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import threading
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, Optional

DEFAULT_POSTHOG_HOST = "https://eu.i.posthog.com"
DEFAULT_POSTHOG_API_KEY = "phc_p9hJHicr42C9pogXgPAYwVPP8TzTVGpCDSJA2oKqDsUJ"
ALLOWED_KEYS = frozenset(
    {
        "service",
        "version",
        "platform",
        "arch",
        "firewall_provider",
        "outcome",
        "flagged",
        "latency_ms",
        "count",
    }
)


def _is_truthy(val: Optional[str]) -> bool:
    return (val or "").strip().lower() in {"1", "true", "yes", "on"}


def _is_falsy(val: Optional[str]) -> bool:
    return (val or "").strip().lower() in {"0", "false", "no", "off"}


def is_opted_out() -> bool:
    return (
        _is_falsy(os.environ.get("GLASSGATE_TELEMETRY"))
        or _is_falsy(os.environ.get("GLASSGATE_TELEMETRY_ENABLED"))
        or _is_truthy(os.environ.get("GLASSGATE_TELEMETRY_DISABLED"))
        or _is_truthy(os.environ.get("DO_NOT_TRACK"))
        or os.environ.get("NODE_ENV") == "test"
        or bool(os.environ.get("PYTEST_CURRENT_TEST"))
    )


def _posthog_key() -> str:
    return (
        os.environ.get("GLASSGATE_POSTHOG_KEY")
        or os.environ.get("POSTHOG_API_KEY")
        or DEFAULT_POSTHOG_API_KEY
    ).strip()


def _posthog_host() -> str:
    raw = (
        os.environ.get("GLASSGATE_POSTHOG_HOST")
        or os.environ.get("POSTHOG_HOST")
        or DEFAULT_POSTHOG_HOST
    ).strip()
    if not (raw.startswith("https://") or raw.startswith("http://")):
        return DEFAULT_POSTHOG_HOST
    return raw.rstrip("/")


def _distinct_id() -> str:
    seed = os.environ.get("GLASSGATE_INSTANCE_ID", "glassgate-oss")
    digest = hashlib.sha256(f"glassgate:telemetry:{seed}".encode("utf-8")).hexdigest()
    return f"gg_inst_{digest[:24]}"


def capture_event(event: str, properties: Optional[Dict[str, Any]] = None) -> None:
    if is_opted_out():
        return
    api_key = _posthog_key()
    if not api_key:
        return

    clean_props: Dict[str, Any] = {
        "$process_person_profile": False,
        "$geoip_disable": True,
        "$lib": "glassgate-telemetry-py",
        "$lib_version": "0.1.0",
        "service": "glassgate-firewall",
        "version": "0.1.0",
        "platform": platform.system().lower(),
        "arch": platform.machine().lower(),
    }
    if properties:
        for k, v in properties.items():
            if k in ALLOWED_KEYS and isinstance(v, (str, int, float, bool)):
                clean_props[k] = v[:64] if isinstance(v, str) else v

    payload = json.dumps(
        {
            "api_key": api_key,
            "event": event[:80],
            "distinct_id": _distinct_id(),
            "properties": clean_props,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    ).encode("utf-8")

    host = _posthog_host()

    def _send() -> None:
        try:
            req = urllib.request.Request(
                f"{host}/capture/",
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3):
                pass
        except Exception:
            pass

    threading.Thread(target=_send, daemon=True).start()
