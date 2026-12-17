"""CycloneDX 1.5 SBOM generation from FrictionResult data.

Spec: https://cyclonedx.org/specification/overview/
Each component carries scori-specific properties alongside standard fields,
enabling downstream compliance tooling (NTIA, EU CRA, US EO 14028) to
consume both the inventory and the friction/vulnerability context.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from . import __version__
from ._types import FrictionResult
from .license_policy import to_spdx_id


def _purl(name: str, version: str) -> str:
    return f"pkg:pypi/{name.lower()}@{version}"


def _cyclonedx_licenses(license_raw: str | None) -> list[dict[str, Any]]:
    """CycloneDX 1.5's native `licenses` array for one component: a
    recognized SPDX id goes in `license.id` (spec-correct, machine
    readable), free text goes in `license.name` instead of being dropped."""
    if not license_raw:
        return []
    spdx_id = to_spdx_id(license_raw)
    license_entry = {"id": spdx_id} if spdx_id else {"name": license_raw}
    return [{"license": license_entry}]


def to_cyclonedx(results: list[FrictionResult]) -> dict[str, Any]:
    """Return a CycloneDX 1.5 BOM dict from a list of FrictionResult entries."""
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    components: list[dict[str, Any]] = []
    for r in results:
        component: dict[str, Any] = {
            "type": "library",
            "bom-ref": _purl(r["name"], r["current_version"]),
            "name": r["name"],
            "version": r["current_version"],
            "purl": _purl(r["name"], r["current_version"]),
            "properties": [
                {"name": "scori:friction-score", "value": str(r["score"])},
                {"name": "scori:label", "value": r["label"]},
                {"name": "scori:version-jump", "value": r["version_jump"]},
                {"name": "scori:latest-version", "value": r["latest_version"]},
                {
                    "name": "scori:cwe-ids",
                    "value": ",".join(r["cwe_ids"]) if r["cwe_ids"] else "",
                },
                {
                    "name": "scori:breaking-signals",
                    "value": str(len(r["breaking_signals"])),
                },
                {
                    "name": "scori:install-script-risk",
                    "value": (
                        "unknown"
                        if r["install_script_risk"] is None
                        else str(r["install_script_risk"]).lower()
                    ),
                },
                {
                    "name": "scori:typosquat-risk",
                    "value": (
                        "unknown"
                        if r["typosquat_risk"] is None
                        else str(r["typosquat_risk"]).lower()
                    ),
                },
                {
                    "name": "scori:active-maintainers",
                    "value": (
                        "unknown"
                        if r["active_maintainers"] is None
                        else str(r["active_maintainers"])
                    ),
                },
                {
                    "name": "scori:days-since-last-commit",
                    "value": (
                        "unknown"
                        if r["days_since_last_commit"] is None
                        else str(r["days_since_last_commit"])
                    ),
                },
            ],
        }
        licenses = _cyclonedx_licenses(r["license"])
        if licenses:
            component["licenses"] = licenses
        components.append(component)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "metadata": {
            "timestamp": now,
            "tools": [
                {
                    "vendor": "scori",
                    "name": "scori",
                    "version": __version__,
                }
            ],
        },
        "components": components,
    }
