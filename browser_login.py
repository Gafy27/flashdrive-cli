"""Local browser login, origin-bound OS credential storage, and session renewal."""

from ._messages import local_message

import base64
import hashlib
import hmac
import json
import math
import os
import secrets
import sys
import time
import webbrowser
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx

from .api import custom_ca_context
from .config import origin
from .errors import NOT_SIGNED_IN_EXIT, TIMEOUT_EXIT, CLIError, exit_status, usage


def auth_request(base, action, body=None):
    try:
        with httpx.Client(
            trust_env=False, follow_redirects=False, timeout=15,
            verify=custom_ca_context() or True,
        ) as client:
            response = client.request(
                "GET" if body is None else "POST",
                origin(base) + "/v1/cli/auth/" + action,
                **({} if body is None else {"json": body}),
            )
        result = response.json()
        if not isinstance(result, dict):
            raise ValueError()
        if not response.is_success:
            error = result.get("error")
            message = (
                error
                if isinstance(error, str)
                else (error.get("message") if isinstance(error, dict) else None)
            )
            raise CLIError(
                error.get("code", "login_unavailable")
                if isinstance(error, dict)
                else "login_required"
                if response.status_code == 401
                else "login_unavailable",
                message
                if isinstance(message, str)
                else local_message("browser_sign_in_is_unavailable_on_this_server"),
                kind="api",
                status=response.status_code,
                exit_code=exit_status("login_unavailable", response.status_code),
            )
        return result
    except (httpx.HTTPError, ValueError):
        raise CLIError(
            "login_unavailable",
            local_message("could_not_complete_sign_in_check_your_connection"),
        ) from None


def session_value(value):
    if (
        not isinstance(value, dict)
        or any(
            not isinstance(value.get(name), str)
            or not value[name]
            or len(value[name]) > 8192
            or any(c.isspace() for c in value[name])
            for name in ("access_token", "refresh_token")
        )
        or not isinstance(value.get("expires_at"), (int, float))
        or not math.isfinite(value["expires_at"])
    ):
        raise CLIError(
            "invalid_session",
            local_message("the_saved_session_is_invalid_run_flashdrive_login"),
        )
    return value


def credential_store():
    import keyring

    allowed = {
        "keyring.backends.macOS",
        "keyring.backends.Windows",
        "keyring.backends.SecretService",
        "keyring.backends.libsecret",
        "keyring.backends.kwallet",
    }
    try:
        backend = keyring.get_keyring()
        candidates = getattr(backend, "backends", [backend])
        for candidate in candidates:
            if type(candidate).__module__ in allowed and candidate.priority > 0:
                return candidate
    except Exception:
        pass
    raise CLIError(
        "credential_store_unavailable",
        local_message("unlock_or_configure_your_operating_system_credential_store"),
    )


def store_id(config, base):
    # Include config directory so test/custom profiles cannot overwrite another installation.
    return hashlib.sha256(
        f"{config.root.absolute()}\n{config.profile}\n{origin(base)}".encode()
    ).hexdigest()


def store_session(config, base, value, backend=None):
    backend = backend or credential_store()
    try:
        backend.set_password(
            "flashdrive-cli", store_id(config, base), json.dumps(session_value(value))
        )
    except CLIError:
        raise
    except Exception:
        raise CLIError(
            "credential_store_unavailable",
            local_message("could_not_save_your_session_in_the_operating"),
        ) from None


def load_session(config, base, backend=None):
    backend = backend or credential_store()
    try:
        value = backend.get_password("flashdrive-cli", store_id(config, base))
        if not value:
            raise CLIError(
                "login_required",
                local_message("run_flashdrive_login_to_sign_in"),
                exit_code=NOT_SIGNED_IN_EXIT,
            )
        return session_value(json.loads(value))
    except CLIError:
        raise
    except Exception:
        raise CLIError(
            "credential_store_unavailable",
            local_message("could_not_read_your_saved_session_unlock_your"),
        ) from None


@contextmanager
def session_lock(config):
    config.root.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = config.root / "session.lock"
    if path.is_symlink() or any(p.is_symlink() for p in path.parents):
        raise usage(local_message("credential_paths_must_not_contain_symlinks"))
    fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "r+b") as stream:
        if sys.platform == "win32":
            import msvcrt

            if os.fstat(stream.fileno()).st_size == 0:
                stream.write(b"0")
                stream.flush()
            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl

            fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            if sys.platform == "win32":
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


def browser_token(config, base):
    with session_lock(config):
        value = load_session(config, base)
        if value["expires_at"] <= time.time() + 60:
            value = session_value(
                auth_request(base, "refresh", {"refresh_token": value["refresh_token"]})
            )
            store_session(config, base, value)
        return value["access_token"]


def browser_logout(config, base):
    with session_lock(config):
        backend = credential_store()
        try:
            value = load_session(config, base, backend)
        except CLIError as error:
            if error.error["code"] == "login_required":
                return
            raise
        # Keep the saved credential if the network fails so revocation can be retried.
        try:
            if value["expires_at"] <= time.time() + 60:
                value = session_value(
                    auth_request(
                        base, "refresh", {"refresh_token": value["refresh_token"]}
                    )
                )
                store_session(config, base, value, backend)
            auth_request(base, "logout", {"access_token": value["access_token"]})
        except CLIError as error:
            if error.error["code"] not in {"login_required", "cli_session_expired"}:
                raise
        try:
            backend.delete_password("flashdrive-cli", store_id(config, base))
        except Exception:
            raise CLIError(
                "credential_store_unavailable",
                local_message("the_session_was_revoked_but_local_cleanup_failed"),
            ) from None


def browser_login(base, *, no_browser=False, timeout=300):
    credential_store()  # Fail before creating a session if secure storage is unavailable.
    metadata = auth_request(base, "config")
    browser_url = metadata.get("browser_url", "")
    parsed = urlsplit(browser_url)
    browser_origin = origin(f"{parsed.scheme}://{parsed.netloc}")
    if parsed.path != "/cli/start" or parsed.query or parsed.fragment:
        raise CLIError(
            "invalid_response",
            local_message("the_server_returned_an_invalid_sign_in_address"),
        )
    verifier = secrets.token_urlsafe(32)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .decode()
        .rstrip("=")
    )
    state = secrets.token_urlsafe(32)
    result: dict[str, str] = {}

    class Handler(BaseHTTPRequestHandler):
        server: HTTPServer

        def log_message(self, *args):
            pass  # Callback URLs contain authorization codes.

        def do_GET(self):
            request = urlsplit(self.path)
            params = parse_qs(request.query)
            valid = (
                self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"
                and request.path == "/callback"
                and len(params.get("state", [])) == 1
                and hmac.compare_digest(params["state"][0], state)
                and len(self.path) <= 4096
                and not result
            )
            code = params.get("code", [])
            error = params.get("error", [])
            if (
                valid
                and len(code) == 1
                and len(code[0]) == 43
                and all(
                    c
                    in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
                    for c in code[0]
                )
                and not error
            ):
                result["code"] = code[0]
            elif valid and len(error) == 1 and error[0] == "access_denied" and not code:
                result["error"] = "access_denied"
            else:
                valid = False
            message = (
                b"Return to your terminal to finish signing in. You can close this tab."
                if valid
                else local_message("invalid_signin_callback").encode("utf-8")
            )
            self.send_response(200 if valid else 400)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(message)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"
            )
            self.end_headers()
            self.wfile.write(message)

        def setup(self):
            super().setup()
            self.connection.settimeout(1)

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.timeout = 0.25
        url = (
            browser_origin
            + "/cli/start?"
            + urlencode(
                {
                    "port": server.server_port,
                    "state": state,
                    "code_challenge": challenge,
                    "api_origin": base,
                }
            )
        )
        print(
            f"Verification code: {state[:8]}\nSign in on this computer:\n{url}",
            file=sys.stderr,
        )
        if not no_browser:
            try:
                webbrowser.open(url)
            except webbrowser.Error:
                pass
        print("Waiting for sign-in…", file=sys.stderr)
        deadline = time.monotonic() + timeout
        while not result and time.monotonic() < deadline:
            server.handle_request()
    if not result:
        raise CLIError(
            "login_timeout",
            local_message("sign_in_timed_out_run_flashdrive_login_again"),
            exit_code=TIMEOUT_EXIT,
        )
    if "error" in result:
        raise CLIError("login_cancelled", local_message("sign_in_cancelled"))
    return session_value(
        auth_request(base, "token", {"code": result["code"], "code_verifier": verifier})
    )
