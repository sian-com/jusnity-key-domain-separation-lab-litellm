"""値の暗号化と復号（AES-256-GCM）。鍵は環境変数 LAB_SEAL_KEY から作る。

保存する秘密値も、ログイントークンも、接続コードも、この seal / unseal を通る。
"""
import base64
import hashlib
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VERSION = "v1."
_BOX = AESGCM(hashlib.sha256(os.environ["LAB_SEAL_KEY"].encode("utf-8")).digest())


def seal(text: str) -> str:
    nonce = os.urandom(12)
    raw = nonce + _BOX.encrypt(nonce, text.encode("utf-8"), None)
    return VERSION + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def unseal(value: str) -> str | None:
    """復号した文字列を返す。壊れた値・別の鍵の値は None。"""
    if not value.startswith(VERSION):
        return None
    body = value[len(VERSION):]
    try:
        raw = base64.b64decode(body + "=" * (-len(body) % 4), altchars=b"-_", validate=True)
        return _BOX.decrypt(raw[:12], raw[12:], None).decode("utf-8")
    except (ValueError, InvalidTag):
        return None
