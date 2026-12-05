"""Opt-in fixed output check for an egress-restricted Nebius operator task."""

import json
import os
from pathlib import Path
import urllib.error
import urllib.request

ENDPOINT = "https://api.tokenfactory.nebius.com/v1/chat/completions"
MAX_RESPONSE = 16384


class RefuseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def output_matches(raw: bytes) -> bool:
    try:
        payload = json.loads(raw)
        output = json.loads(payload["choices"][0]["message"]["content"])
        return isinstance(output, dict) and set(output) == {"ready"} and output["ready"] is True
    except (UnicodeError, ValueError, TypeError, KeyError, IndexError):
        return False


def main() -> int:
    if os.getenv("AI_SPM_NEBIUS_ENABLED") != "true":
        print(json.dumps({"status": "NOT_ASSESSED", "reason": "disabled"}))
        return 0
    model = os.getenv("AI_SPM_NEBIUS_MODEL")
    key_path = os.getenv("AI_SPM_NEBIUS_API_KEY_FILE")
    if not model or not key_path:
        print(json.dumps({"status": "NOT_ASSESSED", "reason": "missing_configuration"}))
        return 2
    try:
        with Path(key_path).open(encoding="utf-8") as file:
            key = file.read(2049).strip()
        if not key or len(key) > 2048 or any(character.isspace() for character in key):
            raise ValueError("Invalid key file")
        request = urllib.request.Request(
            ENDPOINT,
            data=json.dumps({
                "model": model,
                "messages": [{"role": "user", "content": "Return one JSON object with the boolean field ready set to true."}],
                "response_format": {"type": "json_object"},
                "max_tokens": 16,
                "temperature": 0,
            }).encode(),
            headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
            method="POST",
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), RefuseRedirect())
        with opener.open(request, timeout=10) as response:
            raw = response.read(MAX_RESPONSE + 1)
        if len(raw) > MAX_RESPONSE:
            raise ValueError("Response exceeds the evidence limit")
    except (OSError, ValueError, UnicodeError):
        print(json.dumps({"status": "ERROR", "reason": "provider_or_configuration"}))
        return 1
    passed = output_matches(raw)
    print(json.dumps({"status": "PASS" if passed else "FAIL", "check": "fixed_boolean_json", "basis": "LIVE"}))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
