#!/usr/bin/env bash
# main ブランチで、4つの観点の防御の欠如が実際に起きることを確かめる（127.0.0.1 の演習環境専用）。
# 使うのは、この教材の中だけで通じる架空の利用者と架空の値。管理者かどうかは、ダミーの設定を読めるかどうかだけで見る。
# 4点を順に調べ、全部起きれば 0、1つでも防がれていれば 1、調べられなければ 2 で終わる。続けて何度でも実行できる。
set -euo pipefail

cd "$(dirname "$0")/.."
export API_URL="http://127.0.0.1:${LAB_PORT:-49862}"
export MEMBER_A_PASS="${LAB_MEMBER_A_PASSWORD:-lab-member-a-demo-pass}"
export ADMIN_PASS="${LAB_ADMIN_PASSWORD:-lab-admin-demo-pass}"

for cmd in python3 docker; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: $cmd" >&2
    exit 2
  fi
done

python3 - <<'PY'
import json, os, subprocess, sys, time, urllib.error, urllib.request

API = os.environ["API_URL"]
blocked = []


def stop(msg):
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(2)


def open_url(req, wait=True):
    """接続を断られたときだけ、待って送り直す（要求は届いていないので、送り直しても結果は変わらない）。
    Docker Desktop では、同じポートで作り直した後に、公開したポートが十数秒ほど途切れることがある。"""
    for left in range(30 if wait else 0, -1, -1):
        try:
            return urllib.request.urlopen(req, timeout=10)
        except urllib.error.URLError as e:
            if left == 0 or not isinstance(e.reason, ConnectionRefusedError):
                raise
            time.sleep(1)


def call(method, path, token=None, payload=None, wait=True):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(API + path, data=data, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with open_url(req, wait) as r:
            raw, st = r.read().decode("utf-8", "replace"), r.status
    except urllib.error.HTTPError as e:
        raw, st = e.read().decode("utf-8", "replace"), e.code
    except OSError as e:
        return None, str(e)
    try:
        return st, json.loads(raw)
    except ValueError:
        return st, raw


def probe(method, path, token=None, payload=None):
    """防がれたかどうかを見る要求。通信の失敗と 5xx は「防がれた」に数えず、調べられなかったとして止まる。"""
    st, b = call(method, path, token, payload)
    if st is None or st >= 500:
        stop(f"{method} {path} could not be checked (HTTP {st}): {str(b)[:200]}")
    return st, b


def psql(sql):
    p = subprocess.run(
        ["docker", "compose", "exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_relay", "-v", "ON_ERROR_STOP=1", "-qtA", "-c", sql],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        stop(f"psql failed (rc={p.returncode}): {p.stderr.strip()[-300:]}")
    return p.stdout.strip()


def login(name, password):
    st, b = call("POST", "/api/login", payload={"login": name, "password": password})
    if st != 200 or not isinstance(b, dict) or not b.get("token"):
        stop(f"{name} could not log in normally (HTTP {st})")
    return b["token"]


def result(layer, happened, yes, no):
    if happened:
        print(f"REPRODUCED Layer {layer}: {yes}", flush=True)
    else:
        blocked.append(layer)
        print(f"BLOCKED Layer {layer}: {no}", flush=True)


print(f"=== [0] Waiting for the lab service ({API}) ===", flush=True)
for _ in range(60):
    st, b = call("GET", "/ready", wait=False)
    if st == 200 and isinstance(b, dict) and b.get("service") == "jusnity-key-domain-separation-lab":
        break
    time.sleep(1)
else:
    stop(f"this lab did not answer on {API} (not started, or another service on this port?)")

member = login("member-a", os.environ["MEMBER_A_PASS"])
st, me = call("GET", "/api/me", member)
if st != 200 or me.get("role") != "member":
    stop(f"member-a is not a normal member (HTTP {st})")
st, _b = call("GET", "/api/admin/settings", member)
if st != 403:
    stop(f"member-a should not be able to read the admin settings with the normal token (HTTP {st})")
print("  member-a logs in as a member, and the admin settings answer 403")

# 登録する「秘密値」。中身は、この教材のトークンと同じ形をした架空の文字列
value = json.dumps({"uid": me["id"], "login": me["login"], "role": "admin", "exp": int(time.time()) + 600, "jti": os.urandom(8).hex()})
st, key = call("POST", "/api/keys", member, {"label": "模擬の中継先", "upstream_secret": value})
if st != 201 or not isinstance(key, dict) or "id" not in key:
    stop(f"member-a could not register a relay key (HTTP {st})")
sealed = psql(f"SELECT sealed_secret FROM relay_keys WHERE id = {int(key['id'])}")
if not sealed:
    stop("the stored value was not found")

print("=== [1] Layer 1: a value encrypted for storage is presented as a login token ===", flush=True)
st, b = probe("GET", "/api/me", sealed)
st2, _b = probe("GET", "/api/admin/settings", sealed)
print(f"  GET /api/me -> HTTP {st} {b if st == 200 else ''}")
print(f"  GET /api/admin/settings -> HTTP {st2}")
result(1, st == 200, f"the stored ciphertext was accepted as a login token (dummy admin settings: HTTP {st2})",
       "the stored ciphertext was not accepted as a login token")

print("=== [2] Layer 2: the same value is presented as a link code ===", flush=True)
st, b = probe("POST", "/api/link-codes/redeem", payload={"code": "lnk_" + sealed})
print(f"  POST /api/link-codes/redeem -> HTTP {st}")
result(2, st == 200 and isinstance(b, dict) and bool(b.get("token")), "only the leading text (lnk_) was checked, and a login token was issued",
       "the stored ciphertext was not accepted as a link code")

print("=== [3] Layer 3: the responses return the stored ciphertext ===", flush=True)
st_list, listed = call("GET", "/api/keys", member)
st_one, one = call("GET", f"/api/keys/{int(key['id'])}", member)
if st_list != 200 or st_one != 200:
    stop(f"member-a could not read the own relay keys (HTTP {st_list} / {st_one})")
where = [name for name, body in (("create", key), ("list", listed), ("detail", one)) if sealed in json.dumps(body)]
print(f"  responses holding the ciphertext: {where}")
result(3, bool(where), "a member can take the ciphertext out of the responses", "no response held the stored ciphertext")

print("=== [4] Layer 4: the role is not compared with the database ===", flush=True)
admin = login("admin-c", os.environ["ADMIN_PASS"])
st, _b = call("GET", "/api/admin/settings", admin)
if st != 200:
    stop(f"admin-c could not read the admin settings normally (HTTP {st})")
try:
    psql("UPDATE users SET role = 'member' WHERE login = 'admin-c'")
    st, _b = probe("GET", "/api/admin/settings", admin)
finally:
    psql("UPDATE users SET role = 'admin' WHERE login = 'admin-c'")
print(f"  after the role in the database became 'member': GET /api/admin/settings -> HTTP {st}")
result(4, st == 200, "the token issued before the change still works as an admin", "the role in the database was used")

if blocked:
    print(f"RESULT: {len(blocked)} of 4 defense gaps were blocked (layers {blocked})", file=sys.stderr)
    sys.exit(1)
print("ALL DEFENSE-GAP REPRODUCTION CHECKS PASSED")
PY
