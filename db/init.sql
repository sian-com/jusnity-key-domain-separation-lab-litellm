-- 教材用の架空の API 中継サービスの保存先（非公式・架空データ）

CREATE ROLE relay_app LOGIN PASSWORD 'relay_app_demo_pass' NOSUPERUSER NOCREATEDB NOCREATEROLE;

CREATE TABLE users (
    id     INTEGER PRIMARY KEY,
    login  TEXT NOT NULL UNIQUE,
    role   TEXT NOT NULL CHECK (role IN ('member', 'admin')),
    active BOOLEAN NOT NULL DEFAULT true
);

CREATE TABLE relay_keys (
    id            BIGSERIAL PRIMARY KEY,
    owner_id      INTEGER NOT NULL REFERENCES users (id),
    label         TEXT NOT NULL,
    key_hash      TEXT NOT NULL UNIQUE,
    sealed_secret TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE used_link_codes (
    jti     TEXT PRIMARY KEY,
    used_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE service_settings (
    name  TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

GRANT SELECT ON users, service_settings TO relay_app;
GRANT SELECT, INSERT, UPDATE ON relay_keys TO relay_app;
GRANT SELECT, INSERT ON used_link_codes TO relay_app;
GRANT USAGE ON SEQUENCE relay_keys_id_seq TO relay_app;

INSERT INTO users (id, login, role) VALUES
    (1, 'member-a', 'member'),
    (2, 'member-b', 'member'),
    (3, 'admin-c', 'admin');

INSERT INTO service_settings (name, value) VALUES
    ('notice', '架空のお知らせ：第2土曜日は模擬の点検日です'),
    ('requests_per_minute', '60');

-- 以前から保存されている中継先の秘密値（架空）。既定の LAB_SEAL_KEY で暗号化してある。
-- 演習では「すでに保存されている値」として扱う。修正の後も、同じ API キーで中継に使えること。
INSERT INTO relay_keys (owner_id, label, key_hash, sealed_secret, created_at) VALUES
    -- API キー：labkey_demo_member_a_0001 ／ 秘密値：demo-upstream-secret-a-0001
    (1, '以前に登録した中継先', '2a76546db6efd2f7ad875fcb03aea49a8ae1989a86daedc5e270283f3ad3581f',
     'v1.jGxp2K8YaR4--F6f6qCjuc1hRGG5G7USovbf5EmUdacJWtLYdBz2G-S0dWINdx-Sc0Tx_p7CvQ', now() - interval '60 days'),
    -- API キー：labkey_demo_member_b_0001 ／ 秘密値：demo-upstream-secret-b-0001
    (2, '以前に登録した中継先', '9e97e8e834a20629870657c91f7690977803cc533bf7333dbba92beb166ff62d',
     'v1.OupnX9OnoCDsMkUFyTZOg1HHrblS2qgtXJn0YRsQ2kq0e3895ovfIJbYmg8HbnD-PLVd-1KuSQ', now() - interval '45 days');
