from functools import partial
import hashlib
import hmac
import os
from pathlib import Path
import subprocess  # ruff: ignore[suspicious-subprocess-import]
import traceback
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response


api = FastAPI()
PROJECT_ROOT = Path(os.environ["PROJECT_ROOT"])
WEBHOOK_SIGNING_SECRET = os.environ["WEBHOOK_SIGNING_SECRET"].encode("utf-8")
execute = partial(subprocess.run, cwd=PROJECT_ROOT)


async def verify_signature(request: Request, x_hub_signature_256: Annotated[str | None, Header()] = None) -> None:
    """Verify the GitHub webhook HMAC-SHA256 signature against the raw request body."""
    if not x_hub_signature_256:
        raise HTTPException(status_code=403, detail="x-hub-signature-256 header is missing!")
    payload_body = await request.body()  # must be the raw bytes, not re-serialized JSON
    hash_object = hmac.new(WEBHOOK_SIGNING_SECRET, msg=payload_body, digestmod=hashlib.sha256)
    expected_signature = "sha256=" + hash_object.hexdigest()
    if not hmac.compare_digest(expected_signature, x_hub_signature_256):
        raise HTTPException(status_code=403, detail="Request signatures didn't match!")


@api.post("/webhook", dependencies=[Depends(verify_signature)])
def root(p: dict[str, Any]):
    payload: dict[str, dict[str, str]] = p
    name = payload["registry_package"]["name"]

    try:
        execute(["./repo", "ci", "full-deploy"], cwd=PROJECT_ROOT)
    except Exception:
        traceback.print_exc()
        return Response(status_code=500)

    return Response(status_code=204, content=name)


@api.get("/health")
def health():
    return "ok"
