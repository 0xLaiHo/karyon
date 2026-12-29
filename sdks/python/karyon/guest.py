from __future__ import annotations

from typing import Any, Optional

import httpx

from .models import KaryonAPIError

DEFAULT_HUB_SOCKET = "/run/karyon/hub.sock"


class KaryonGuestClient:
    """Zero-MCP-dependency in-Capsule guest helper (`karyon-guest`) talking local HTTP JSON
    directly over `/run/karyon/hub.sock` (ADR-0003)."""

    def __init__(
        self,
        socket_path: str = DEFAULT_HUB_SOCKET,
        timeout: float = 15.0,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        self.socket_path = socket_path
        resolved_transport = (
            transport if transport is not None else httpx.HTTPTransport(uds=socket_path)
        )
        self._client = httpx.Client(
            base_url="http://karyon-hub.local",
            transport=resolved_transport,
            timeout=timeout,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> KaryonGuestClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def list_capabilities(self) -> dict[str, Any]:
        resp = self._client.get("/v1/capabilities")
        if resp.status_code >= 400:
            raise KaryonAPIError(resp.status_code, resp.text)
        return resp.json()

    def activate_capability(
        self, capability_id: str, scope: Optional[dict[str, Any]] = None
    ) -> dict[str, Any]:
        resp = self._client.post(
            "/v1/plugins/activate",
            json={"capabilityId": capability_id, "scope": scope},
        )
        if resp.status_code >= 400:
            raise KaryonAPIError(resp.status_code, resp.text)
        return resp.json()
