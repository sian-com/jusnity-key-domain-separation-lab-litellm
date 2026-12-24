"""教材用の架空の API 中継サービス（非公式・架空データ）。

利用者は、中継先の API の秘密値を登録して、中継用の API キーを受け取る。中継のとき、サービスは保存した秘密値を復号して使う。
外部への通信はしない。中継先へ渡すはずの値の指紋（SHA-256 の先頭16桁）を返すだけの模擬。

この main ブランチには、教材用に次の欠陥を意図的に残している（層1・2と、層4の役割は identity.py）。
  層3：キーの発行・一覧・詳細の応答に、保存用の暗号文をそのまま入れている。
  層4：中継のとき、キーを登録した利用者が停止されていないかを確かめていない。
"""
import hashlib
import hmac
import os
import secrets

import psycopg
from fastapi import Depends, FastAPI, Header, HTTPException
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

from identity import Principal, issue_link_code, issue_login_token, read_login_token, redeem_link_code
from sealbox import seal, unseal

SERVICE, SEED = "jusnity-key-domain-separation-lab", "key-domain-v1"
DSN = os.environ["DATABASE_URL"]
PASSWORDS = {
    "member-a": os.environ["LAB_MEMBER_A_PASSWORD"],
    "member-b": os.environ["LAB_MEMBER_B_PASSWORD"],
    "admin-c": os.environ["LAB_ADMIN_PASSWORD"],
}
if not all(PASSWORDS.values()) or len(set(PASSWORDS.values())) != len(PASSWORDS):
    raise RuntimeError("demo passwords must be non-empty and different from each other")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


class LoginIn(BaseModel):
    login: str = Field(max_length=100)
    password: str = Field(max_length=200)


class KeyIn(BaseModel):
    label: str = Field(min_length=1, max_length=100)
    upstream_secret: str = Field(min_length=1, max_length=4000)


class CodeIn(BaseModel):
    code: str = Field(max_length=8000)


def db():
    with psycopg.connect(DSN, row_factory=dict_row) as conn:
        yield conn


def bearer(authorization: str | None = Header(None)) -> str:
    scheme, _, token = (authorization or "").partition(" ")
    if scheme != "Bearer" or not token.strip():
        raise HTTPException(401, "authentication_required")
    return token.strip()


def current_user(token: str = Depends(bearer), conn=Depends(db)) -> Principal:
    user = read_login_token(conn, token)
    if user is None:
        raise HTTPException(401, "authentication_required")
    return user


def admin_user(user: Principal = Depends(current_user)) -> Principal:
    if user.role != "admin":
        raise HTTPException(403, "admin_only")
    return user


def key_view(row: dict) -> dict:
    return {
        "id": row["id"],
        "label": row["label"],
        "created_at": row["created_at"],
        "metadata": {"upstream_secret": row["sealed_secret"]},  # 欠陥（層3）：保存用の暗号文をそのまま返している
    }


@app.get("/ready")
def ready(conn=Depends(db)):
    conn.execute("SELECT 1 FROM relay_keys LIMIT 1")
    return {"service": SERVICE, "seed": SEED}


@app.post("/api/login")
def login(body: LoginIn, conn=Depends(db)):
    expected = PASSWORDS.get(body.login)
    if expected is None or not hmac.compare_digest(expected.encode("utf-8"), body.password.encode("utf-8")):
        raise HTTPException(401, "authentication_required")
    row = conn.execute("SELECT id, login, role FROM users WHERE login = %s AND active", (body.login,)).fetchone()
    if row is None:
        raise HTTPException(401, "authentication_required")
    return {"token": issue_login_token(row["id"], row["login"], row["role"])}


@app.get("/api/me")
def me(user: Principal = Depends(current_user)):
    return {"id": user.uid, "login": user.login, "role": user.role}


@app.post("/api/keys", status_code=201)
def create_key(body: KeyIn, user: Principal = Depends(current_user), conn=Depends(db)):
    api_key = "labkey_" + secrets.token_hex(16)
    row = conn.execute(
        "INSERT INTO relay_keys (owner_id, label, key_hash, sealed_secret) VALUES (%s, %s, %s, %s) RETURNING *",
        (user.uid, body.label, hashlib.sha256(api_key.encode("utf-8")).hexdigest(), seal(body.upstream_secret)),
    ).fetchone()
    return {**key_view(row), "api_key": api_key}


@app.get("/api/keys")
def list_keys(user: Principal = Depends(current_user), conn=Depends(db)):
    rows = conn.execute("SELECT * FROM relay_keys WHERE owner_id = %s ORDER BY id", (user.uid,)).fetchall()
    return {"items": [key_view(r) for r in rows]}


@app.get("/api/keys/{key_id}")
def read_key(key_id: int, user: Principal = Depends(current_user), conn=Depends(db)):
    row = conn.execute("SELECT * FROM relay_keys WHERE id = %s AND owner_id = %s", (key_id, user.uid)).fetchone()
    if row is None:
        raise HTTPException(404, "not_found")
    return key_view(row)


@app.post("/api/relay")
def relay(api_key: str = Depends(bearer), conn=Depends(db)):
    """模擬の中継。中継用の API キーで呼ぶ。"""
    digest = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
    # 欠陥（層4）：キーを登録した利用者が停止されていないか（users.active）を見ていない
    row = conn.execute("SELECT * FROM relay_keys WHERE key_hash = %s", (digest,)).fetchone()
    if row is None:
        raise HTTPException(401, "authentication_required")
    secret = unseal(row["sealed_secret"])
    if secret is None:
        raise HTTPException(502, "stored_secret_unreadable")
    return {"relayed": True, "label": row["label"], "secret_fingerprint": hashlib.sha256(secret.encode("utf-8")).hexdigest()[:16]}


@app.post("/api/link-codes", status_code=201)
def create_link_code(user: Principal = Depends(current_user)):
    """別の端末をログインさせるための、5分・1回だけ有効な接続コード。"""
    return {"code": issue_link_code(user)}


@app.post("/api/link-codes/redeem")
def redeem(body: CodeIn, conn=Depends(db)):
    token = redeem_link_code(conn, body.code)
    if token is None:
        raise HTTPException(401, "invalid_code")
    return {"token": token}


@app.get("/api/admin/settings")
def admin_settings(_user: Principal = Depends(admin_user), conn=Depends(db)):
    """管理者だけが読める、架空の設定。"""
    rows = conn.execute("SELECT name, value FROM service_settings ORDER BY name").fetchall()
    return {"settings": {r["name"]: r["value"] for r in rows}}
