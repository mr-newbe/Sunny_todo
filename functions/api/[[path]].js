// Cloudflare Pages Function - Todo App V2 API (다중 사용자)
// Auth:
//   POST /api/auth/register {username, password} - 회원가입 → {token}
//   POST /api/auth/login    {username, password} - 로그인 → {token}
//   POST /api/auth/logout   {token}              - 로그아웃
//   GET  /api/auth/check                         - 토큰 확인 → {valid, user_id, username}
// State:
//   GET /api/state   (X-Auth-Token) - 사용자별 상태 로드
//   PUT /api/state   (X-Auth-Token) - 사용자별 상태 저장

async function sha256(text) {
    const data = new TextEncoder().encode(text);
    const hash = await crypto.subtle.digest("SHA-256", data);
    return Array.from(new Uint8Array(hash)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function randomToken() {
    const arr = new Uint8Array(32);
    crypto.getRandomValues(arr);
    return Array.from(arr).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function uid() {
    const arr = new Uint8Array(16);
    crypto.getRandomValues(arr);
    return "u-" + Array.from(arr).map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function getUserByToken(db, token) {
    if (!token) return null;
    const row = await db
        .prepare("SELECT s.user_id, u.username FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?")
        .bind(token)
        .first();
    return row || null;
}

export async function onRequest(context) {
    const { request, env } = context;
    const url = new URL(request.url);
    const method = request.method;
    const db = env.todo_db;

    const corsHeaders = {
        "Content-Type": "application/json",
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, PUT, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, X-Auth-Token",
    };

    if (!db) {
        return new Response(JSON.stringify({ error: "DB binding missing" }), {
            status: 500, headers: corsHeaders,
        });
    }

    try {
        if (method === "OPTIONS") {
            return new Response(null, { status: 204, headers: corsHeaders });
        }

        const path = url.pathname;
        const token = request.headers.get("X-Auth-Token") || "";

        // ========== 회원가입 ==========
        if (path.endsWith("/auth/register") && method === "POST") {
            const body = await request.json();
            const username = String(body.username || "").trim().toLowerCase();
            const password = String(body.password || "");
            if (!username || username.length < 2) {
                return new Response(JSON.stringify({ error: "사용자 이름은 2자 이상이어야 합니다" }), {
                    status: 400, headers: corsHeaders,
                });
            }
            if (!/^[a-z0-9_.-]+$/.test(username)) {
                return new Response(JSON.stringify({ error: "사용자 이름은 영문/숫자/._-만 사용 가능합니다" }), {
                    status: 400, headers: corsHeaders,
                });
            }
            if (password.length < 4) {
                return new Response(JSON.stringify({ error: "비밀번호는 4자 이상이어야 합니다" }), {
                    status: 400, headers: corsHeaders,
                });
            }
            const dup = await db.prepare("SELECT id FROM users WHERE username = ?").bind(username).first();
            if (dup) {
                return new Response(JSON.stringify({ error: "이미 사용 중인 사용자 이름입니다" }), {
                    status: 409, headers: corsHeaders,
                });
            }
            const userId = uid();
            const salt = randomToken().slice(0, 16);
            const hash = await sha256(salt + password);
            await db.prepare("INSERT INTO users (id, username, salt, password_hash) VALUES (?, ?, ?, ?)")
                .bind(userId, username, salt, hash)
                .run();
            const t = randomToken();
            await db.prepare("INSERT INTO sessions (token, user_id) VALUES (?, ?)").bind(t, userId).run();
            return new Response(JSON.stringify({ token: t, username }), { status: 201, headers: corsHeaders });
        }

        // ========== 로그인 ==========
        if (path.endsWith("/auth/login") && method === "POST") {
            const body = await request.json();
            const username = String(body.username || "").trim().toLowerCase();
            const password = String(body.password || "");
            const user = await db.prepare("SELECT * FROM users WHERE username = ?").bind(username).first();
            if (!user) {
                return new Response(JSON.stringify({ error: "사용자를 찾을 수 없습니다" }), {
                    status: 401, headers: corsHeaders,
                });
            }
            const hash = await sha256(user.salt + password);
            if (hash !== user.password_hash) {
                return new Response(JSON.stringify({ error: "비밀번호가 틀렸습니다" }), {
                    status: 401, headers: corsHeaders,
                });
            }
            const t = randomToken();
            await db.prepare("INSERT INTO sessions (token, user_id) VALUES (?, ?)").bind(t, user.id).run();
            return new Response(JSON.stringify({ token: t, username: user.username }), {
                status: 200, headers: corsHeaders,
            });
        }

        // ========== 로그아웃 ==========
        if (path.endsWith("/auth/logout") && method === "POST") {
            const body = await request.json();
            const t = String(body.token || "");
            if (t) {
                await db.prepare("DELETE FROM sessions WHERE token = ?").bind(t).run();
            }
            return new Response(JSON.stringify({ success: true }), { status: 200, headers: corsHeaders });
        }

        // ========== 토큰 확인 ==========
        if (path.endsWith("/auth/check") && method === "GET") {
            const user = await getUserByToken(db, token);
            return new Response(
                user
                    ? JSON.stringify({ valid: true, user_id: user.user_id, username: user.username })
                    : JSON.stringify({ valid: false }),
                { status: 200, headers: corsHeaders }
            );
        }

        // ========== 상태 로드/저장 (사용자별) ==========
        if (path.endsWith("/state")) {
            const user = await getUserByToken(db, token);
            if (!user) {
                return new Response(JSON.stringify({ error: "인증 필요" }), {
                    status: 401, headers: corsHeaders,
                });
            }
            const stateKey = `state:${user.user_id}`;

            if (method === "GET") {
                const row = await db.prepare("SELECT value FROM app_state WHERE key = ?").bind(stateKey).first();
                if (row) {
                    return new Response(row.value, { status: 200, headers: corsHeaders });
                }
                return new Response(JSON.stringify(null), { status: 200, headers: corsHeaders });
            }

            if (method === "PUT") {
                const body = await request.json();
                const state = body.state;
                if (state === undefined) {
                    return new Response(JSON.stringify({ error: "state required" }), {
                        status: 400, headers: corsHeaders,
                    });
                }
                const value = typeof state === "string" ? state : JSON.stringify(state);
                await db
                    .prepare(
                        "INSERT INTO app_state (key, value, updated_at) VALUES (?, ?, datetime('now')) " +
                        "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')"
                    )
                    .bind(stateKey, value)
                    .run();
                return new Response(JSON.stringify({ success: true }), { status: 200, headers: corsHeaders });
            }
        }

        return new Response(JSON.stringify({ error: "Not found" }), {
            status: 404, headers: corsHeaders,
        });
    } catch (e) {
        console.error("API error:", e);
        return new Response(JSON.stringify({ error: String(e.message || e) }), {
            status: 500, headers: corsHeaders,
        });
    }
}
