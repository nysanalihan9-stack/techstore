import hashlib
import json
import os
import secrets
from itertools import product
from typing import List

from fastapi import FastAPI, Request, Form, Depends, HTTPException, status, responses
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy.util.cython import returns

from database import engine, SessionLocal, Base, User, Product, Order

app = FastAPI(title="TechStore API")
security = HTTPBasic()

os.makedirs("static", exist_ok=True)
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

Base.metadata.create_all(bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    pwd_hash = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100000).hex()
    return f"{salt}:{pwd_hash}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, pwd_hash = stored_hash.split(":")
        new_hash = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100000).hex()
        return secrets.compare_digest(pwd_hash, new_hash)
    except ValueError:
        return False


def get_current_user(request: Request, db: Session):
    user_id = request.cookies.get("user_id")
    if not user_id:
        return None
    return db.query(User).filter(User.id == int(user_id)).first()


def init_db():
    db = SessionLocal()
    try:
        if db.query(Product).count() == 0:
            initial_products = [
                Product(category="noutbuki", badge="Акция", badge_color="#ff9f1c", title="Ноутбук Acer Nitro V15 ANV15-52 15,6\"", price=1117142, stock=81, image="https://placehold.co"),
                Product(category="noutbuki", badge="Хит", badge_color="#e74c3c", title="Ноутбук Acer Nitro V16 AI ANV16-42 16\"", price=1358280, stock=59, image="https://placehold.co"),
                Product(category="noutbuki", badge="Новинка", badge_color="#16a085", title="Игровой ноутбук ASUS ROG Strix G16 RTX 4070", price=1490000, stock=12, image="https://placehold.co"),
                Product(category="noutbuki", badge="Распродажа", badge_color="#8e44ad", title="Ноутбук Lenovo IdeaPad Slim 5 16IAH8", price=429990, stock=24, image="https://placehold.co"),
                Product(category="ram", badge="Хит", badge_color="#e74c3c", title="Оперативная память Kingston FURY Beast 16GB DDR5 5200MHz", price=38500, stock=45, image="https://placehold.co"),
                Product(category="ram", badge="Новинка", badge_color="#16a085", title="Оперативная память Corsair Vengeance 32GB (2x16GB) DDR5", price=74900, stock=19, image="https://placehold.co"),
                Product(category="ram", badge="Акция", badge_color="#ff9f1c", title="Оперативная память Samsung 8GB DDR4 3200MHz", price=14200, stock=110, image="https://placehold.co"),
                Product(category="ssd", badge="Хит", badge_color="#e74c3c", title="SSD накопитель Samsung 980 PRO 1TB NVMe M.2", price=56000, stock=30, image="https://placehold.co"),
            ]
            db.add_all(initial_products)
            db.commit()
    finally:
        db.close()


init_db()


def verify_admin(credentials: HTTPBasicCredentials = Depends(security)):
    correct_username = secrets.compare_digest(credentials.username, "admin")
    correct_password = secrets.compare_digest(credentials.password, "12345")
    if not (correct_username and correct_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Неверный логин или пароль администратора",
            headers={"WWW-Authenticate": "Basic"},
        )
    return credentials.username


class OrderItem(BaseModel):
    id: int
    title: str
    price: int
    qty: int


class OrderCreate(BaseModel):
    customer_name: str
    phone: str
    items: List[OrderItem]
    total_price: int


@app.get("/", response_class=HTMLResponse)
async def read_root(request: Request, db: Session = Depends(get_db)):
    current_user = get_current_user(request, db)
    rows = db.query(Product).all()
    products = []
    for r in rows:
        item = {
            "id": r.id, "category": r.category, "badge": r.badge,
            "badge_color": r.badge_color, "title": r.title,
            "price": r.price, "stock": r.stock, "image": r.image,
            "price_formatted": f"{r.price:,}".replace(",", " ")
        }
        products.append(item)
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={"products": products, "user": current_user}
    )


@app.get("/catalog/{category_slug}", response_class=HTMLResponse)
async def catalog_page(request: Request, category_slug: str, db: Session = Depends(get_db)):
    current_user = get_current_user(request, db)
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

    rows = db.query(Product).filter(Product.category == category_slug).all()
    products = []
    for r in rows:
        item = {
            "id": r.id, "category": r.category, "badge": r.badge,
            "badge_color": r.badge_color, "title": r.title,
            "price": r.price, "stock": r.stock, "image": r.image,
            "price_formatted": f"{r.price:,}".replace(",", " ")
        }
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

@app.post("/register")
async def register_user(name: str = Form(...), email: str = Form(...), password: str = Form(...), db: Session = Depends(get_db)):
    existing = db.query(User).filter(User.email == email.lower()).first()
    if existing:
        raise HTTPException(status_code=400, detail="Пользователь с таким Email уже зарегистрирован")

    new_user = User(name=name, email=email.lower(), password_hash=hash_password(password))
    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    response = RedirectResponse(url="/", status_code=303)
    response.set_cookie(key="user_id", value=str(new_user.id), httponly=True)
    return response


@app.post("/login")
async def login_user(email: str = Form(...), password: str = Form(...), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == email.lower()).first()
    if not user or not verify_password(password, user.password_hash):
        raise HTTPException(status_code=401, detail="Неверный Email или пароль")

    response = RedirectResponse(url="/", status_code=303)
    response.set_cookie(key="user_id", value=str(user.id), httponly=True)
    return response

@app.get("/logout")
async def logout_user():
    response = RedirectResponse(url="/", status_code=303)
    response.delete_cookie(key="user_id")
    return response

@app.post("/api/order")
async def create_order(order: OrderCreate, db: Session = Depends(get_db)):
    items_str = json.dumps([item.model_dump() for item in order.items], ensure_ascii=False)
    new_order = Order(
        customer_name=order.customer_name,
        phone=order.phone,
        items_json=items_str,
        total_price=order.total_price
    )
    db.add(new_order)


    for item in order.items:
        product = db.query(Product).filter(Product.id == item.id).first()
        if product:
            product.stock = max(0, product.stock - item.qty)

    db.commit()
    db.refresh(new_order)
    return {"status": "success", "order_id": new_order.id}

@app.get("/admin", response_class=HTMLResponse)
async def admin_panel(request: Request, username: str = Depends(verify_admin), db: Session = Depends(get_db)):
    orders_rows = db.query(Order).order_by(Order.id.desc()).all()
    products = db.query(Product).all()
    orders = []
    for o in orders_rows:
        orders.append({
            "id": o.id,
            "customer_name": o.customer_name,
            "phone": o.phone,
            "total_price": o.total_price,
            "created_at": o.created_at,
            "items": json.loads(o.items_json)

        })
    return  templates.TemplateResponse(
        request=request,
        name="admin.html",
        context={"orders": orders, "products": products}
    )

@app.post("/admin/add-product")
async def add_product(category: str = Form(...), badge: str= Form(...), badge_color: str= Form("#00a878"), title: str = Form(...), price: int = Form(...), stock: int = Form(...), image: str = Form(...), username: str = Depends(verify_admin), db: Session = Depends(get_db)):
    new_prod = Product(category=category, badge=badge, badge_color=badge_color, title=title, stock=stock, image=image)
    db.add(new_prod)
    db.commit()
    return  RedirectResponse(url="/admin", status_code=303)