"""Natural language to a constrained, validated filter plan. Never execute model SQL."""

from __future__ import annotations

import ipaddress
import json
import os
import re
from datetime import datetime, timedelta, timezone
from urllib.request import Request, urlopen

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class QueryFilters(BaseModel):
    model_config = ConfigDict(extra="forbid")
    since: datetime
    until: datetime
    rule_id: str | None = Field(default=None, max_length=64)
    flow_id: str | None = Field(default=None, max_length=256)
    source_ip: str | None = None
    target_ip: str | None = None
    destination_port: int | None = Field(default=None, ge=1, le=65535)
    event: str | None = Field(default=None, max_length=64)
    severity: str | None = Field(default=None, pattern="^(info|low|medium|high|critical)$")
    violation: bool | None = None

    @field_validator("since", "until")
    @classmethod
    def aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("time must include timezone")
        return value.astimezone(timezone.utc)

    @field_validator("source_ip", "target_ip")
    @classmethod
    def valid_ip(cls, value: str | None) -> str | None:
        return str(ipaddress.ip_address(value)) if value is not None else None

    @model_validator(mode="after")
    def ordered(self) -> "QueryFilters":
        if self.since > self.until or self.until - self.since > timedelta(days=7):
            raise ValueError("query interval must be ordered and at most seven days")
        return self

    def database_filters(self) -> dict:
        value = self.model_dump(exclude_none=True)
        value["since"] = self.since.isoformat()
        value["until"] = self.until.isoformat()
        return value


def _fallback(query: str, now: datetime, active_rule: str) -> QueryFilters:
    duration = re.search(r"(?:last|past)\s+(\d{1,3})\s*(minutes?|hours?|days?)", query, re.I)
    seconds = 24 * 3600
    if duration:
        count = int(duration.group(1))
        unit = duration.group(2).lower()
        seconds = count * (60 if unit.startswith("minute") else 3600 if unit.startswith("hour") else 86400)
    seconds = min(seconds, 7 * 86400)
    port = re.search(r"\bport\s+(\d{1,5})\b", query, re.I)
    addresses = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", query)
    severity = re.search(r"\b(info|low|medium|high|critical)\b", query, re.I)
    return QueryFilters(
        since=now - timedelta(seconds=seconds), until=now,
        rule_id=active_rule if re.search(r"brute[ -]?force|ssh", query, re.I) else None,
        destination_port=int(port.group(1)) if port else None,
        source_ip=addresses[0] if addresses else None,
        severity=severity.group(1).lower() if severity else None,
        violation=True if re.search(r"\bviolations?\b", query, re.I) else None,
    )


def translate(query: str, *, active_rule: str, now: datetime | None = None) -> tuple[QueryFilters, str]:
    if not 1 <= len(query.strip()) <= 500:
        raise ValueError("query must contain 1 to 500 characters")
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    model = os.environ.get("ARGUS_OLLAMA_MODEL")
    if model:
        schema = QueryFilters.model_json_schema()
        prompt = ("Extract filters for ARGUS EFSM transition logs. Return only JSON matching the schema. "
                  "Use UTC ISO timestamps. Maximum lookback 7 days. Do not output SQL. "
                  f"Current UTC time: {current.isoformat()}. Active rule: {active_rule}. Query: {query}")
        payload = json.dumps({"model": model, "prompt": prompt, "format": schema,
                              "stream": False, "options": {"temperature": 0}}).encode()
        request = Request("http://127.0.0.1:11434/api/generate", data=payload,
                          headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urlopen(request, timeout=10) as response:
                result = json.loads(response.read(32_000))
            filters = QueryFilters.model_validate_json(result["response"])
            return filters, "ollama"
        except (OSError, ValueError, KeyError, json.JSONDecodeError):
            pass
    return _fallback(query, current, active_rule), "rules"
