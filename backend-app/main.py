"""
Backend Demo Application — simulates a real web app behind the WAF.
"""
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI(title="Demo Backend Application")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

PRODUCTS = [
    {"id": 1, "name": "Laptop Pro", "price": 1299.99, "category": "electronics"},
    {"id": 2, "name": "Wireless Mouse", "price": 29.99, "category": "electronics"},
    {"id": 3, "name": "Python Cookbook", "price": 49.99, "category": "books"},
]


class LoginRequest(BaseModel):
    username: str
    password: str


class SearchRequest(BaseModel):
    query: str


@app.get("/")
async def root():
    return {"message": "Demo backend is running", "version": "1.0.0"}


@app.get("/api/products")
async def get_products(category: str = None):
    if category:
        return [p for p in PRODUCTS if p["category"] == category]
    return PRODUCTS


@app.get("/api/products/{product_id}")
async def get_product(product_id: int):
    product = next((p for p in PRODUCTS if p["id"] == product_id), None)
    return product or {"error": "not found"}


@app.post("/api/login")
async def login(req: LoginRequest):
    # Demo only — never do this in production
    if req.username == "admin" and req.password == "demo123":
        return {"token": "demo-jwt-token", "user": req.username}
    return {"error": "invalid credentials"}


@app.post("/api/search")
async def search(req: SearchRequest, request: Request):
    waf_label = request.headers.get("X-WAF-Label", "normal")
    results = [p for p in PRODUCTS if req.query.lower() in p["name"].lower()]
    return {"results": results, "waf_label": waf_label, "query": req.query}


@app.get("/api/users")
async def get_users():
    return [
        {"id": 1, "name": "Alice", "role": "admin"},
        {"id": 2, "name": "Bob", "role": "user"},
    ]


@app.get("/health")
async def health():
    return {"status": "ok"}
