"""Demo routes for application onboarding behind a WAF-like layer."""

from __future__ import annotations

from typing import Dict, List

from fastapi import APIRouter, Header, HTTPException, Path

from app.models import ContactRequest, LoginRequest, Product, SearchRequest, UpdateEmailRequest
from app.validators import is_reasonable_search_query, is_valid_email_address, normalize_token

router = APIRouter()

PRODUCTS: List[Product] = [
    Product(id=1, name="Cloud Firewall Subscription", category="security", price_usd=149.0),
    Product(id=2, name="Secure API Gateway", category="platform", price_usd=219.0),
    Product(id=3, name="Threat Detection Add-on", category="security", price_usd=99.0),
]

PROFILE_DATA: Dict[str, str] = {
    "user_id": "u-1001",
    "name": "Demo Analyst",
    "email": "analyst@example.com",
    "role": "security-reviewer",
}

ORDERS = [
    {"order_id": 4001, "status": "processing", "amount": 149.0},
    {"order_id": 4002, "status": "shipped", "amount": 219.0},
]


@router.get("/health")
def health() -> dict:
    """Service health endpoint."""
    return {"status": "ok", "service": "application-security-validation-lab"}


@router.get("/products", response_model=List[Product])
def get_products() -> List[Product]:
    """List available demo products."""
    return PRODUCTS


@router.get("/products/{product_id}", response_model=Product)
def get_product(product_id: int = Path(..., ge=1)) -> Product:
    """Fetch a single product by ID."""
    for item in PRODUCTS:
        if item.id == product_id:
            return item
    raise HTTPException(status_code=404, detail="Product not found")


@router.post("/login")
def login(request: LoginRequest) -> dict:
    """Demo login endpoint with fixed credentials."""
    if request.username == "demo.user" and request.password == "ChangeMe123!":
        return {"message": "Login successful", "token": "demo-token-001"}
    raise HTTPException(status_code=401, detail="Invalid username or password")


@router.post("/search")
def search(request: SearchRequest) -> dict:
    """Demo search endpoint used for payload behavior testing."""
    if not is_reasonable_search_query(request.query):
        raise HTTPException(status_code=400, detail="Invalid search query")
    return {
        "query": request.query,
        "limit": request.limit,
        "results": ["demo-result-1", "demo-result-2"],
    }


@router.post("/contact")
def contact(request: ContactRequest) -> dict:
    """Demo contact endpoint used to test request validation flow."""
    if not is_valid_email_address(request.email):
        raise HTTPException(status_code=400, detail="Invalid email address")
    return {
        "message": "Contact request received",
        "reference_id": "ct-2026-001",
        "submitted_by": request.name,
    }


def _require_demo_token(authorization: str | None) -> None:
    token = normalize_token(authorization)
    if token != "demo-token-001":
        raise HTTPException(status_code=401, detail="Missing or invalid auth token")


@router.get("/api/profile")
def api_profile(authorization: str | None = Header(default=None)) -> dict:
    """Protected demo profile endpoint."""
    _require_demo_token(authorization)
    return PROFILE_DATA


@router.get("/api/orders")
def api_orders(authorization: str | None = Header(default=None)) -> dict:
    """Protected demo orders endpoint."""
    _require_demo_token(authorization)
    return {"orders": ORDERS}


@router.post("/api/update-email")
def api_update_email(
    request: UpdateEmailRequest,
    authorization: str | None = Header(default=None),
) -> dict:
    """Protected demo endpoint that updates profile email."""
    _require_demo_token(authorization)
    if not is_valid_email_address(request.new_email):
        raise HTTPException(status_code=400, detail="Invalid email address")
    PROFILE_DATA["email"] = request.new_email
    return {"message": "Email updated", "new_email": request.new_email}
