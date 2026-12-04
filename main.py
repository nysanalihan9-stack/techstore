import hashlib
import json
import os
import secrets
import sqlite3
from itertools import product
from typing import List


from fastapi import FastAPI, Request, Form, Depends, HTTPException, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pandas.core.indexes import category
from pydantic import BaseModel

app = FastAPI()
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")
security = HTTPBasic()

DB_NAME = "shop.db"


def hash_password(password: str, salt: bytes = None) -> str:
    if salt is None:
        salt = os.urandom(16)
    pwd_hash = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    return f"{salt.hex()}:{pwd_hash.hex()}"


def verify_password(password: str, stored_value: str) -> bool:
    salt_hex, hash_hex = stored_value.split(":")
    salt = bytes.fromhex(salt_hex)
    new_hash = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    return secrets.compare_digest(new_hash.hex(), hash_hex)


def verify_admin(credentials: HTTPBasicCredentials = Depends(security)):
    is_user_ok = secrets.compare_digest(credentials.username.encode("utf8"), b"admin")
    is_pass_ok = secrets.compare_digest(credentials.password.encode("utf8"), b"admin123")
    if not (is_user_ok and is_pass_ok):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Неверный логин или пароль администратора",
            headers={"WWW-Authenticate": "Basic"},
        )
    return credentials.username


def init_db():
    with sqlite3.connect(DB_NAME) as conn:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                category TEXT,
                badge TEXT,
                badge_color TEXT,
                title TEXT,
                price INTEGER,
                stock INTEGER,
                image TEXT
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                customer_name TEXT,
                phone TEXT,
                items_json TEXT,
                total_price INTEGER,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        cursor.execute("SELECT COUNT(*) FROM products")
        if cursor.fetchone()[0] == 0:
            initial_products = [
                # Ноутбуки
                ("noutbuki", "Акция", "#ff9f1c", "Ноутбук Acer Nitro V15 ANV15-52 15,6\"", 1117142, 81,
                 "https://placehold.co"),
                ("noutbuki", "Хит", "#e74c3c", "Ноутбук Acer Nitro V16 AI ANV16-42 16\"", 1358280, 59,
                 "https://placehold.co"),
                ("noutbuki", "Новинка", "#16a085", "Игровой ноутбук ASUS ROG Strix G16 RTX 4070", 1490000, 12,
                 "https://placehold.co"),
                ("noutbuki", "Распродажа", "#8e44ad", "Ноутбук Lenovo IdeaPad Slim 5 16IAH8", 429990, 24,
                 "https://placehold.co"),

                # Оперативная память
                ("ram", "Хит", "#e74c3c", "Оперативная память Kingston FURY Beast 16GB DDR5 5200MHz", 38500, 45,
                 "https://placehold.co"),
                ("ram", "Новинка", "#16a085", "Оперативная память Corsair Vengeance 32GB (2x16GB) DDR5", 74900, 19,
                 "https://placehold.co"),
                ("ram", "Акция", "#ff9f1c", "Оперативная память Samsung 8GB DDR4 3200MHz", 14200, 110,
                 "https://placehold.co"),

                # Жесткие диски и SSD
                ("ssd", "Хит", "#e74c3c", "SSD накопитель Samsung 980 PRO 1TB NVMe M.2", 56000, 30,
                 "https://placehold.co")
            ]
            cursor.executemany(
                "INSERT INTO products (category, badge, badge_color, title, price, stock, image) VALUES (?, ?, ?, ?, ?, ?, ?)",
                initial_products
            )
        conn.commit()


init_db()


def get_current_user(request: Request):
    user_email = request.cookies.get("user_email")
    if not user_email:
        return None
    with sqlite3.connect(DB_NAME) as conn:
        conn.row_factory = sqlite3.Row
        user = conn.execute("SELECT id, name, email FROM users WHERE email = ?", (user_email,)).fetchone()
        return dict(user) if user else None


class OrderItem(BaseModel):
    title: str
    price: int
    quantity: int


class OrderCreate(BaseModel):
    customer_name: str
    phone: str
    items: List[OrderItem]
    total_price: int


@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    current_user = get_current_user(request)
    with sqlite3.connect(DB_NAME) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM products").fetchall()
        products = []
        for r in rows:
            item = dict(r)
            item["price_formatted"] = f"{item['price']:,}".replace(",", " ")
            products.append(item)

    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={"promo_products": products, "user": current_user}
    )


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, error: str = None, success: str = None):
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"error": error, "success": success}
    )


@app.post("/register")
async def register_user(name: str = Form(...), email: str = Form(...), password: str = Form(...)):
    pwd_hash = hash_password(password)
    try:
        with sqlite3.connect(DB_NAME) as conn:
            conn.execute(
                "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
                (name.strip(), email.strip().lower(), pwd_hash)
            )
            conn.commit()
    except sqlite3.IntegrityError:
        return RedirectResponse(url="/login?error=Этот+Email+уже+зарегистрирован", status_code=303)

    response = RedirectResponse(url="/", status_code=303)
    response.set_cookie(key="user_email", value=email.strip().lower(), httponly=True)
    return response


@app.post("/login")
async def login_user(email: str = Form(...), password: str = Form(...)):
    with sqlite3.connect(DB_NAME) as conn:
        conn.row_factory = sqlite3.Row
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email.strip().lower(),)).fetchone()

    if not user or not verify_password(password, user["password_hash"]):
        return RedirectResponse(url="/login?error=Неверный+Email+или+пароль", status_code=303)

    response = RedirectResponse(url="/", status_code=303)
    response.set_cookie(key="user_email", value=user["email"], httponly=True)
    return response


@app.get("/logout")
async def logout_user():
    response = RedirectResponse(url="/", status_code=303)
    response.delete_cookie("user_email")
    return response


@app.post("/api/order")
async def create_order(order: OrderCreate):
    with sqlite3.connect(DB_NAME) as conn:
        cursor = conn.cursor()
        items_data = [item.model_dump() for item in order.items]
        cursor.execute(
            "INSERT INTO orders (customer_name, phone, items_json, total_price) VALUES (?, ?, ?, ?)",
            (order.customer_name, order.phone, json.dumps(items_data, ensure_ascii=False), order.total_price)
        )
        order_id = cursor.lastrowid
        for item in order.items:
            cursor.execute(
                "UPDATE products SET stock = MAX(0, stock - ?) WHERE title = ?",
                (item.quantity, item.title)
            )
        conn.commit()
        print(f"🔥 НОВЫЙ ЗАКАЗ №{order_id} от {order.customer_name} ({order.phone}) на сумму {order.total_price} ₸")
    return {"status": "success", "order_id": order_id}


@app.get("/catalog/{category_slug}", response_class=HTMLResponse)
async def catalog_page(request: Request, category_slug: str, brand: str = None):
    current_user = get_current_user(request)

    categories = [
        {"slug": "noutbuki", "name": "Ноутбуки"},
        {"slug": "ram", "name": "Оперативная память"},
        {"slug": "ssd", "name": "Жесткие диски и SSD"},
        {"slug": "kompyutery", "name": "Компьютеры"},
        {"slug": "monobloki", "name": "Моноблоки"},
        {"slug": "monitory", "name": "Мониторы"},
    ]

    category_names = {
        "noutbuki": "Ноутбуки в Астане",
        "ram": "Оперативная память",
        "ssd": "Жесткие диски и SSD",
        "kompyutery": "Компьютеры",
        "monobloki": "Моноблоки",
        "monitory": "Мониторы",
    }
    page_title = category_names.get(category_slug, "Каталог")

    with sqlite3.connect(DB_NAME) as conn:
        conn.row_factory = sqlite3.Row
        # Фильтр строго по выбранной категории
        rows = conn.execute("SELECT * FROM products WHERE category = ?", (category_slug,)).fetchall()
        products = []
        for r in rows:
            item = dict(r)
            item["price_formatted"] = f"{item['price']:,}".replace(",", " ")
            products.append(item)

    return templates.TemplateResponse(
        request=request,
        name="catalog.html",
        context={
            "products": products,
            "categories": categories,
            "active_category": category_slug,
            "page_title": page_title,
            "user": current_user
        }
    )


@app.get("/admin", response_class=HTMLResponse)
async def admin_panel(request: Request):
    with sqlite3.connect(DB_NAME) as conn:
        conn.row_factory = sqlite3.Row
        products = [dict(r) for r in conn.execute("SELECT * FROM products ORDER BY id DESC").fetchall()]
        users = [dict(r) for r in conn.execute("SELECT id, name, email, created_at FROM users ORDER BY id DESC").fetchall()]
        orders_raw = [dict(r) for r in conn.execute("SELECT * FROM orders ORDER BY id DESC").fetchall()]

        orders = []
        for o in orders_raw:
            o["items"] = json.loads(o["items_json"])
            o["total_formatted"] = f"{o['total_price']:,}".replace(",", " ")
            orders.append(o)

    return templates.TemplateResponse(
        request=request,
        name="admin.html",
        context={"products": products, "orders": orders, "users": users}
    )


@app.post("/admin/add-product")
async def add_product(
    title: str = Form(...),
    category: str = Form(...),
    price: int = Form(...),
    stock: int = Form(...),
    image: str = Form(...)
):
    badges = {
        "promo": ("Акция", "#ff9f1c"),
        "hit": ("Хит", "#e74c3c"),
        "new": ("Новинка", "#16a085"),
        "sale": ("Распродажа", "#8e44ad")
    }
    badge, badge_color = badges.get(category, ("Товар", "#3498db"))

    with sqlite3.connect(DB_NAME) as conn:
        conn.execute(
            "INSERT INTO products (category, badge, badge_color, title, price, stock, image) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (category, badge, badge_color, title, price, stock, image or "https://placehold.co")
        )
        conn.commit()
    return RedirectResponse(url="/admin", status_code=303)
