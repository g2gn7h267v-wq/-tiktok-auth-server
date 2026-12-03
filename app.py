
import os
import json
import secrets
import requests

from flask import Flask, request, redirect, session, Response
from urllib.parse import urlencode

app = Flask(__name__)

app.secret_key = os.environ.get(
    "FLASK_SECRET_KEY",
    secrets.token_hex(32)
)

app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax"
)

CLIENT_KEY = os.environ.get("TIKTOK_CLIENT_KEY", "")
CLIENT_SECRET = os.environ.get("TIKTOK_CLIENT_SECRET", "")
PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "").rstrip("/")

SCOPES = "video.publish,video.upload"

AUTHORIZE_URL = "https://www.tiktok.com/v2/auth/authorize/"
TOKEN_URL = "https://open.tiktokapis.com/v2/oauth/token/"


def page(message):
    response = Response(
        message,
        content_type="text/html; charset=utf-8"
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.route("/")
def home():
    return page("""
    <h2>TikTok Authentication Server</h2>
    <p>인증 서버가 정상적으로 실행 중입니다.</p>
    <a href="/oauth">TikTok 로그인 시작</a>
    """)


@app.route("/health")
def health():
    return {"status": "ok"}


@app.route("/oauth")
def oauth():
    if not CLIENT_KEY or not CLIENT_SECRET or not PUBLIC_BASE_URL:
        return page("""
        <h3>환경변수 설정이 필요합니다.</h3>
        Render의 Environment 설정을 확인해 주세요.
        """), 500

    state = secrets.token_urlsafe(32)
    session["oauth_state"] = state

    redirect_uri = PUBLIC_BASE_URL + "/callback"

    params = {
        "client_key": CLIENT_KEY,
        "response_type": "code",
        "scope": SCOPES,
        "redirect_uri": redirect_uri,
        "state": state
    }

    return redirect(AUTHORIZE_URL + "?" + urlencode(params))


@app.route("/callback")
def callback():
    received_state = request.args.get("state", "")
    saved_state = session.pop("oauth_state", "")

    if not saved_state or not secrets.compare_digest(
        received_state, saved_state
    ):
        return page("<h3>인증 상태 확인 실패</h3>"), 400

    if request.args.get("error"):
        error = request.args.get("error")
        description = request.args.get("error_description", "")
        return page(
            "<h3>TikTok 인증 실패</h3>"
            f"<p>{error}</p><p>{description}</p>"
        ), 400

    code = request.args.get("code")

    if not code:
        return page("<h3>인증 코드가 없습니다.</h3>"), 400

    redirect_uri = PUBLIC_BASE_URL + "/callback"

    data = {
        "client_key": CLIENT_KEY,
        "client_secret": CLIENT_SECRET,
        "code": code,
        "grant_type": "authorization_code",
        "redirect_uri": redirect_uri
    }

    try:
        result = requests.post(
            TOKEN_URL,
            data=data,
            headers={
                "Content-Type": "application/x-www-form-urlencoded"
            },
            timeout=30
        )

        token_data = result.json()

    except Exception:
        return page("<h3>토큰 서버 연결에 실패했습니다.</h3>"), 502

    if result.status_code != 200 or "access_token" not in token_data:
        error_text = json.dumps(
            token_data,
            ensure_ascii=False,
            indent=2
        )
        return page(
            "<h3>토큰 발급 실패</h3>"
            f"<pre>{error_text}</pre>"
        ), 400

    output = json.dumps(
        token_data,
        ensure_ascii=False,
        indent=2
    )

    return page("""
    <h2>인증 성공!</h2>
    <p>아래 토큰은 안전하게 보관하세요.</p>
    <p>다른 사람에게 공유하지 마세요.</p>
    <pre>""" + output + """</pre>
    <p>이 페이지를 닫기 전에 토큰을 안전하게 복사하세요.</p>
    """)


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 10000))
    )
