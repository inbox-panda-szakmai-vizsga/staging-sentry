from functools import partial
import hashlib
import hmac
import os
from pathlib import Path
import subprocess  # ruff: ignore[suspicious-subprocess-import]
import traceback

from fastapi import FastAPI, HTTPException, Response


api = FastAPI()
PROJECT_ROOT = Path(os.environ["PROJECT_ROOT"])
execute = partial(subprocess.run, cwd=PROJECT_ROOT)


def verify_signature(payload_body: bytes, secret_token: str, signature_header: str):

    if not signature_header:
        raise HTTPException(status_code=403, detail="x-hub-signature-256 header is missing!")
    hash_object = hmac.new(secret_token.encode("utf-8"), msg=payload_body, digestmod=hashlib.sha256)
    expected_signature = "sha256=" + hash_object.hexdigest()
    if not hmac.compare_digest(expected_signature, signature_header):
        raise HTTPException(status_code=403, detail="Request signatures didn't match!")


@api.post("/webhook")
def root(payload: ):
    try:
        execute(["./repo", "ci", "full-deploy"], cwd=PROJECT_ROOT)
    except Exception:
        traceback.print_exc()
        return Response(status_code=500)

    return Response(status_code=204)


@api.get("/health")
def health():
    return "ok"
