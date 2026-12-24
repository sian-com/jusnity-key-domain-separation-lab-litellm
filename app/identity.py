"""ログイントークンと接続コードの発行・検証。

この main ブランチには、教材用に次の欠陥を意図的に残している。
  層1：ログイントークンを、保存用の値と同じ鍵・同じ形で暗号化している。検証側は、復号できたことだけを根拠に中身を信じる。
  層2：接続コードは、先頭の文字列（lnk_）だけを確かめて、保存用の値と同じ復号をしている。
  層4：利用者の役割を、データベースではなくトークンの中身から決めている。
"""
import os
import secrets
import time

from pydantic import BaseModel, ValidationError

from sealbox import seal, unseal

LOGIN_TTL = int(os.environ.get("LAB_LOGIN_TTL_SECONDS", "600"))
CODE_TTL = 300
CODE_PREFIX = "lnk_"


class Principal(BaseModel):
    uid: int
    login: str
    role: str
    exp: int


class LinkCode(Principal):
    jti: str


def issue_login_token(uid: int, login: str, role: str) -> str:
    return seal(Principal(uid=uid, login=login, role=role, exp=int(time.time()) + LOGIN_TTL).model_dump_json())


def read_login_token(conn, token: str) -> Principal | None:
    text = unseal(token)  # 欠陥（層1）：保存用の値を復号する関数を、そのまま使っている
    if text is None:
        return None
    try:
        principal = Principal.model_validate_json(text)
    except ValidationError:
        return None
    if principal.exp <= time.time():
        return None
    return principal  # 欠陥（層4）：役割も、停止されたかどうかも、データベースで確かめていない


def issue_link_code(user: Principal) -> str:
    claims = LinkCode(uid=user.uid, login=user.login, role=user.role, exp=int(time.time()) + CODE_TTL, jti=secrets.token_hex(16))
    return CODE_PREFIX + seal(claims.model_dump_json())


def redeem_link_code(conn, code: str) -> str | None:
    """接続コードをログイントークンに引き換える。使えるのは1回だけ。"""
    if not code.startswith(CODE_PREFIX):
        return None
    text = unseal(code[len(CODE_PREFIX):])  # 欠陥（層2）：確かめたのは先頭の文字列だけで、中身の用途は分からない
    if text is None:
        return None
    try:
        claims = LinkCode.model_validate_json(text)
    except ValidationError:
        return None
    if claims.exp <= time.time():
        return None
    used = conn.execute("INSERT INTO used_link_codes (jti) VALUES (%s) ON CONFLICT DO NOTHING", (claims.jti,))
    if used.rowcount != 1:
        return None
    return issue_login_token(claims.uid, claims.login, claims.role)
