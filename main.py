import hashlib
import hmac
import logging
import os
from pathlib import Path
import subprocess  # ruff: ignore[suspicious-subprocess-import]
import traceback
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response


api = FastAPI()
logger = logging.getLogger("uvicorn.error")
PROJECT_ROOT = Path(os.environ["PROJECT_ROOT"])
WEBHOOK_SIGNING_SECRET = os.environ["WEBHOOK_SIGNING_SECRET"].encode("utf-8")
GH_USER = os.environ["GH_USER"]
GH_PAT = os.environ["GH_PAT"]
REGISTRY = "ghcr.io"


def execute(cmd: list[str], stdin_data: str | None = None) -> None:
    """Run cmd on the host (via PID 1's namespaces) in PROJECT_ROOT, raising on failure."""
    nsenter = ["nsenter", "-t", "1", "-m", "-u", "-i", "-n", "-p", "--"]
    host_cd = ["sh", "-c", 'cd "$1" && shift && exec "$@"', "sh", str(PROJECT_ROOT)]
    subprocess.run([*nsenter, *host_cd, *cmd], input=stdin_data, text=True, check=True)  # ruff: ignore[subprocess-without-shell-equals-true]  # cmd is never user input


async def verify_signature(request: Request, x_hub_signature_256: Annotated[str | None, Header()] = None) -> None:
    """Verify the GitHub webhook HMAC-SHA256 signature against the raw request body."""
    if not x_hub_signature_256:
        raise HTTPException(status_code=403, detail="x-hub-signature-256 header is missing!")
    payload_body = await request.body()  # must be the raw bytes, not re-serialized JSON
    hash_object = hmac.new(WEBHOOK_SIGNING_SECRET, msg=payload_body, digestmod=hashlib.sha256)
    expected_signature = "sha256=" + hash_object.hexdigest()
    if not hmac.compare_digest(expected_signature, x_hub_signature_256):
        raise HTTPException(status_code=403, detail="Request signatures didn't match!")


def registry_login() -> None:
    """Log the host's docker into the registry. The PAT goes via stdin so it never appears in argv / ps."""
    execute(["docker", "login", REGISTRY, "--username", GH_USER, "--password-stdin"], stdin_data=GH_PAT)


@api.post("/webhook", dependencies=[Depends(verify_signature)])
def root(p: dict[str, Any]):
    payload: dict[str, dict[str, str]] = p
    name = payload["registry_package"]["name"]

    try:
        registry_login()
        execute(["./repo", "ci", "full-deploy"])
    except Exception:
        traceback.print_exc()
        return Response(status_code=500)

    logger.info(f"Deployed after publish of {name}")
    return Response(status_code=201, content=name)


@api.get("/health")
def health():
    return "ok"
