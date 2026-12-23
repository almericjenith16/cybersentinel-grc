"""Safe Intentionally Vulnerable Localhost Test Web Application for Live Actual Scan Evidence.

Runs ONLY on 127.0.0.1:8099 for authorized CyberSentinel GRC demonstration.
"""

from __future__ import annotations

from fastapi import FastAPI, Query, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

vuln_app = FastAPI(title="SentinelPay Test Web App (Intentionally Vulnerable Local Lab Target)")

vuln_app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@vuln_app.get("/", response_class=HTMLResponse)
def index(response: Response):
    # Intentionally omit CSP, X-Frame-Options, and X-Content-Type-Options for live scan verification
    response.headers["Server"] = "SentinelPay-Dev-Flask/0.9-insecure-lab"
    return """
    <html>
      <head><title>SentinelPay Test Portal (Authorized Local Lab Target)</title></head>
      <body style="font-family: sans-serif; padding: 2rem; background: #fffbf2; color: #1e293b;">
        <h1>SentinelPay Local Vulnerability Test Application</h1>
        <p>This intentionally vulnerable localhost application runs for authorized CyberSentinel GRC passive HTTP &amp; TCP scanning.</p>
        <ul>
          <li><code>/.env.example</code> — Exposed environment template (simulated secret config leak)</li>
          <li><code>/api/debug-config</code> — Exposed debug diagnostics endpoint</li>
          <li><code>/login?next=...</code> — Unvalidated redirect target reflection</li>
          <li>Missing security headers: <code>Content-Security-Policy</code>, <code>X-Frame-Options</code>, <code>X-Content-Type-Options</code></li>
        </ul>
      </body>
    </html>
    """


@vuln_app.get("/.env.example", response_class=PlainTextResponse)
def exposed_env():
    return "APP_ENV=lab_demo\nSAMPLE_API_MODE=unrestricted_test_key_placeholder\nDB_HOST=127.0.0.1\n"


@vuln_app.get("/api/debug-config", response_class=JSONResponse)
def debug_config():
    return {
        "service": "SentinelPay-Test-Lab",
        "debug": True,
        "cors": "*",
        "note": "Intentional test endpoint for CyberSentinel GRC actual scan evidence.",
    }


@vuln_app.get("/login", response_class=HTMLResponse)
def login_preview(next: str = Query(default="/dashboard")):
    return f"<html><body><h2>SentinelPay Login</h2><p>Redirect destination: {next}</p></body></html>"


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(vuln_app, host="127.0.0.1", port=8099)
