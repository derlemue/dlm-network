"""Pydantic-v2-Schemas für die `dlm-network` Interactive Suite API."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    token: str = Field(min_length=8, max_length=256)


class RunActionRequest(BaseModel):
    params: dict[str, Any] = Field(default_factory=dict)
