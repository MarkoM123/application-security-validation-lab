"""Pydantic models for demo app request/response payloads."""

from __future__ import annotations

from pydantic import BaseModel, Field


class Product(BaseModel):
    """Demo product model."""

    id: int
    name: str
    category: str
    price_usd: float


class LoginRequest(BaseModel):
    """Login request payload."""

    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=6, max_length=128)


class SearchRequest(BaseModel):
    """Search request payload."""

    query: str = Field(min_length=1, max_length=200)
    limit: int = Field(default=10, ge=1, le=50)


class ContactRequest(BaseModel):
    """Contact request payload."""

    name: str = Field(min_length=2, max_length=80)
    email: str = Field(min_length=5, max_length=254)
    message: str = Field(min_length=5, max_length=1000)


class UpdateEmailRequest(BaseModel):
    """API update-email payload."""

    new_email: str = Field(min_length=5, max_length=254)
