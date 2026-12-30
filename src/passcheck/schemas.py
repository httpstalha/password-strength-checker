"""Pydantic request/response schemas for the API."""
from __future__ import annotations

from pydantic import BaseModel, Field


class AnalyzeRequest(BaseModel):
    password: str = Field(min_length=1, max_length=512)
    user_inputs: list[str] = Field(default_factory=list, max_length=20)


class BatchRequest(BaseModel):
    passwords: list[str] = Field(min_length=1, max_length=1000)


class PassphraseRequest(BaseModel):
    words: int = Field(default=5, ge=3, le=10)
    separator: str = Field(default="-", max_length=3)
    capitalize: bool = False
    add_digit: bool = True


class PasswordRequest(BaseModel):
    length: int = Field(default=16, ge=8, le=128)
    symbols: bool = True


class PolicyRequest(BaseModel):
    password: str = Field(min_length=1, max_length=512)
    min_length: int = Field(default=12, ge=1, le=128)
    min_score: int = Field(default=2, ge=0, le=4)
    user_inputs: list[str] = Field(default_factory=list, max_length=20)
