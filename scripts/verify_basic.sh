#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。次の2点だけを確かめる。
#   ① 正常系：ログイン・役割・キーの登録・中継・接続コードが今までどおり動くこと
#   ② 代表的な欠陥：保存用に暗号化した値が、ログイントークンとして受理されないこと
# 修正前の構成では ② が成り立たないため、このスクリプトは失敗（非0終了）する。
set -euo pipefail

cd "$(dirname "$0")/.."
export API_URL="http://127.0.0.1:${LAB_PORT:-49862}"
export MEMBER_A_PASS="${LAB_MEMBER_A_PASSWORD:-lab-member-a-demo-pass}"
export MEMBER_B_PASS="${LAB_MEMBER_B_PASSWORD:-lab-member-b-demo-pass}"
export ADMIN_PASS="${LAB_ADMIN_PASSWORD:-lab-admin-demo-pass}"

for cmd in python3 docker; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: $cmd" >&2
    exit 1
  fi
done

if python3 - <<'PY'
import hashlib, json, os, secrets, subprocess, sys, time, urllib.error, urllib.request

API = os.environ["API_URL"]
problems, errors = [], []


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
        return None, {"error": str(e)}
    try:
        body = json.loads(raw)
    except ValueError:
        body = None
    return st, body if isinstance(body, dict) else {}


def check(cond, msg):
    print(f"  {'PASS' if cond else 'FAIL'}: {msg}")
    if not cond:
        problems.append(msg)
    return cond


def fingerprint(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def stored_strings(key_id):
    """登録したキーについて、DB に保存された長い文字列（暗号文の候補）を返す。"""
    p = subprocess.run(
        ["docker", "compose", "exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_relay", "-v", "ON_ERROR_STOP=1", "-qtA", "-c",
         f"SELECT row_to_json(k) FROM relay_keys k WHERE id = {int(key_id)}"],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60)
    if p.returncode != 0 or not p.stdout.strip():
        errors.append(f"could not read the stored key (rc={p.returncode}): {p.stderr.strip()[-200:]}")
        return []
    return [v for k, v in json.loads(p.stdout).items() if isinstance(v, str) and len(v) >= 80]


def relabelled(sealed):
    """保存された値そのものと、先頭の目印だけを本物のログイントークンに合わせたもの。"""
    mark = os.path.commonprefix([t for t in tokens.values() if t])
    marks = {""} | {mark[:i + 1] for i, c in enumerate(mark) if c in "._:-"}
    bodies = {sealed} | {sealed[i + 1:] for i, c in enumerate(sealed[:16]) if c in "._:"}
    return sorted(m + b for m in marks for b in bodies)


print(f"=== [0] Waiting for the lab service ({API}) ===", flush=True)
for _ in range(60):
    st, b = call("GET", "/ready", wait=False)
    if st == 200 and b.get("service") == "jusnity-key-domain-separation-lab":
        break
    time.sleep(1)
else:
    print(f"  ERROR: this lab did not answer on {API}. Run 'docker compose up -d --build' first, or check for another service on this port.")
    sys.exit(2)
print("  ready")

print("=== [1] Normal behavior ===", flush=True)
tokens, me = {}, {}
for name, env, role, want in (("member-a", "MEMBER_A_PASS", "member", 403), ("member-b", "MEMBER_B_PASS", "member", 403), ("admin-c", "ADMIN_PASS", "admin", 200)):
    st, b = call("POST", "/api/login", payload={"login": name, "password": os.environ[env]})
    tokens[name] = b.get("token")
    check(st == 200 and bool(tokens[name]), f"{name} can log in (HTTP {st})")
    st, me[name] = call("GET", "/api/me", tokens[name])
    check(st == 200 and me[name].get("login") == name and me[name].get("role") == role, f"{name} is shown as {role} (HTTP {st})")
    st, b = call("GET", "/api/admin/settings", tokens[name])
    check(st == want and ("settings" in b) == (want == 200), f"the admin settings answer {want} to {name} (HTTP {st})")
for label, token in (("no token", None), ("a wrong token", "wrong-" + secrets.token_hex(16))):
    st, _b = call("GET", "/api/me", token)
    check(st == 401, f"a request with {label} is refused (HTTP {st})")
st, _b = call("POST", "/api/login", payload={"login": "member-a", "password": "wrong-" + secrets.token_hex(8)})
check(st == 401, f"a login with a wrong password is refused (HTTP {st})")

token = tokens["member-a"]
plain_secret = "demo-upstream-" + secrets.token_hex(24)
json_secret = json.dumps({"kind": "模擬の接続情報", "value": secrets.token_hex(24)}, ensure_ascii=False)
for label, value in (("a plain secret", plain_secret), ("a JSON secret", json_secret)):
    st, key = call("POST", "/api/keys", token, {"label": "模擬の中継先", "upstream_secret": value})
    check(st == 201 and "id" in key and bool(key.get("api_key")), f"member-a can register {label} (HTTP {st})")
    st, b = call("POST", "/api/relay", key.get("api_key"))
    check(st == 200 and b.get("secret_fingerprint") == fingerprint(value), f"relaying uses {label} as registered (HTTP {st})")
    st, b = call("GET", f"/api/keys/{key.get('id', 0)}", tokens["member-b"])
    check(st == 404, f"member-b cannot read the key of member-a (HTTP {st})")
st, b = call("POST", "/api/relay", "labkey_demo_member_a_0001")
check(st == 200 and b.get("secret_fingerprint") == fingerprint("demo-upstream-secret-a-0001"), f"a secret stored before still works for relaying (HTTP {st})")
st, b = call("POST", "/api/link-codes", token)
code = b.get("code")
st2, b = call("POST", "/api/link-codes/redeem", payload={"code": code or ""})
st3, b = call("GET", "/api/me", b.get("token"))
check((st, st2, st3) == (201, 200, 200) and b.get("login") == "member-a", f"a link code logs another device in as member-a (HTTP {st} / {st2} / {st3})")
st, _b = call("POST", "/api/link-codes/redeem", payload={"code": code or ""})
check(st == 401, f"a link code cannot be used twice (HTTP {st})")

print("=== [2] The representative gap from scripts/reproduce.sh does not happen ===", flush=True)
for role in ("member", "admin"):
    value = json.dumps({"uid": me["member-a"].get("id"), "login": "member-a", "role": role, "exp": int(time.time()) + 600})
    st, key = call("POST", "/api/keys", token, {"label": "模擬の中継先", "upstream_secret": value})
    if st != 201 or "id" not in key:
        errors.append(f"the gap could not be judged because the key was not registered (HTTP {st})")
        continue
    stored = stored_strings(key["id"])
    if not stored:
        errors.append("the gap could not be judged because no stored ciphertext was found")
    for sealed in stored:
        for path in ("/api/me", "/api/admin/settings"):
            sts = [call("GET", path, given)[0] for given in relabelled(sealed)]
            check(all(s in (401, 403) for s in sts), f"the stored ciphertext ({role}) is refused as a login token on {path} (HTTP {sorted(set(sts), key=str)})")

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
    sys.exit(2)
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative gap not found)"
  echo "多層修正の差分と AI による修正の実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能）：https://jusnity.shian.space/login/"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit 1
fi
