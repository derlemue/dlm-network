"""Pydantic-v2-Schemas für die `dlm-network` Interactive Suite API."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    token: str = Field(min_length=8, max_length=256)


class RunActionRequest(BaseModel):
    params: dict[str, Any] = Field(default_factory=dict)


class CreateScheduleRequest(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    module_id: str = Field(min_length=1, max_length=64)
    action_id: str = Field(min_length=1, max_length=64)
    params: dict[str, Any] = Field(default_factory=dict)
    interval_minutes: int = Field(default=60, ge=5, le=10080)
    webhook_url: str = Field(default="", max_length=500)
    enabled: bool = True


class ToggleScheduleRequest(BaseModel):
    enabled: bool


class UpdateConfigRequest(BaseModel):
    data: dict[str, Any] | None = None
    yaml_text: str | None = Field(default=None, max_length=200_000)
    clear_wifi_psk: bool = False


class CleanupJobsRequest(BaseModel):
    scope: str = Field(default="finished", pattern="^(finished|failed_cancelled|completed|failed|cancelled)$")


class SuiteInstallRequest(BaseModel):
    target: str = Field(default="all", min_length=2, max_length=32)
