# Bisheng 3.0.2 `user/regist` — Unauthenticated Self-Registration Vulnerability Audit & Reproduction

[![CVE](https://img.shields.io/badge/CVE-Unassigned-lightgrey)](https://github.com/taalsa/Bisheng-open-registration-free-llm-quota)
[![CVSS](https://img.shields.io/badge/CVSS_3.1-5.3_Medium_(suggested)-yellow)](https://www.first.org/cvss/v3-1/specification-document)
[![CWE-306](https://img.shields.io/badge/CWE-306-red)](https://cwe.mitre.org/data/definitions/306.html)
[![Status](https://img.shields.io/badge/status-draft-yellow)](https://github.com/taalsa/Bisheng-open-registration-free-llm-quota)

> **Vulnerability (source + report):** Bisheng 3.0.2 serves self-registration at `POST /api/v1/user/regist`. The handler quoted in the audit source screenshot (`bisheng/user/api/user.py:50-55`) keeps the `# Captcha Verification` comment at line 52 and then calls `UserService.user_register(user)` (line 53) and returns `resp_200(db_user)` (line 54); no captcha verification appears in those lines, and the screenshot annotation reads "regist() endpoint: captcha comment with no actual verification below it." Registration is switched on in the shipped configuration: `enable_registration: true` at `bisheng/initdb_config.yaml:93` (**source**), and the report records `use_captcha: False` as the default (**report**). The registration service quoted in the second source screenshot (`bisheng/user/domain/services/user.py:352-361`) gates its captcha branch behind `if settings.get_from_db("use_captcha"):` (line 354); the report adds that with the captcha switch off the account is created and granted the ordinary `DefaultRole` (**report**).
>
> **Impact (report + run):** an anonymous visitor can create an ordinary account: the recorded terminal screenshot (`screenshots/04`) shows the script's registration line reporting success with `user_id=39` (`create_time 2026-11-21T00:37:07`) and the script's first verdict item reporting that anonymous registration returned 200 and allocated a user_id, `True (PASS)` (**script verdict**; the HTTP status itself is not displayed in the capture). The audit report records `user_id=21` for an anonymous registration and states that the new account can then chat with `glm-5.3` for free (`exp_v7_open_reg.py`, `EXP_SUCCESS=True`). The report rates the finding **medium** ("cost consumption + entry point of the attack chain", translated) and describes the effect as a cost attack — repeated self-registration could consume the enterprise LLM token quota (potential impact; the scale and any availability impact are not confirmed in the materials); it names the self-registered account as the attack starting point of findings #2 (DoS) and #3 (IDOR). Classified as **CWE-306 — Missing Authentication for Critical Function**.

**Evidence labels used in this file:** **source** = read from the audit source screenshots (`screenshots/01`-`03`); **run** = observed in the terminal screenshot `screenshots/04` (a cropped capture of one execution); **script verdict** = the exploit's own printed PASS / `EXP_SUCCESS` lines (script judgement, not an independent measurement); **report** = recorded in the audit report and not re-measured here; **inference** = reasoned from code semantics or deployment, not directly observed.

**Internal tracking ID:** `BS-2026-007`

## Metadata

| Field | Value |
|---|---|
| Affected product | Bisheng 3.0.2 (default configuration: `enable_registration: true` in `initdb_config.yaml:93`; `use_captcha: False` per the report; deployment under test: local instance at `http://127.0.0.1:7860`). Supported range to be confirmed: the project's `SECURITY.md` (last updated September 2026) lists 3.0.x as the current release line, while the repository's Releases page shows v3.1.0 (published 2026-12-08) as the latest stable release; the tested version is 3.0.2 |
| Vulnerable component | `bisheng/user/api/user.py:50` (`regist()`, `POST /api/v1/user/regist`); `bisheng/user/domain/services/user.py:352` (`user_register()`); `bisheng/initdb_config.yaml:93` (`enable_registration: true`) |
| Vulnerability type | CWE-306 — Missing Authentication for Critical Function (report wording: missing authentication / abuse, translated) |
| Taint source | anonymous HTTP client of `POST /api/v1/user/regist` (`user_name`, RSA-encrypted `password`, caller-chosen `external_id`) |
| Trigger condition | `enable_registration: true` (shipped default, **source**) and `use_captcha: False` (**report**); the shipped script's registration request carries `user_name`, an RSA-encrypted `password` and `external_id` in one JSON body, with no cookie, token or captcha answer |
| CVSS 3.1 | **5.3 Medium** — draft suggested assessment, not a score from the report — `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L`. Derivation: `AV:N` — the registration endpoint is served over HTTP; `AC:L` — one JSON POST completes registration (the password is RSA-encrypted client-side with the key from `/api/v1/user/public_key`); `PR:N` — the registration request carries no credential; `UI:N` — no interaction; `S:U` — the impact stays inside the Bisheng platform; `C:N` — the registration endpoint itself returns no other user's data (the report's information disclosure is its separate finding #3); `I:N` — registration creates only the caller's own account (both **inference** from the quoted code); `A:L` — limited basis: the report describes continuing consumption of the enterprise LLM token quota as a cost attack and does not quantify it, while FIRST's CVSS 3.1 definition of `A:L` is reduced performance or interruptions in resource availability. The report gives no numeric score and rates the finding **medium**; the chained effects of findings #2/#3 are not folded into this vector. This is a draft suggestion for maintainer review; the form calculates the score |
| Verified effect | **run** (`screenshots/04`, one execution, cropped at its right and bottom edges): the registration line reports success `user_id=39` (`create_time 2026-11-21T00:37:07`); the chat line shows no answer text in the crop; the visible verdict item reports that anonymous registration returned 200 and allocated a user_id, `True (PASS)` (**script verdict**; the HTTP status is not displayed in the capture); the final verdict line is not visible in the capture. **report**: anonymous registration allocated `user_id=21` and the new account chatted with `glm-5.3` (`exp_v7_open_reg.py`, `EXP_SUCCESS=True`); the report's caption for the screenshot reads "registration success + free-chat marker echo" (translated) |

## Summary

Bisheng 3.0.2 serves user self-registration at `POST /api/v1/user/regist`. The handler quoted in the audit source screenshot (`bisheng/user/api/user.py:50-55`) carries the `# Captcha Verification` comment at line 52, then calls `UserService.user_register(user)` (line 53) and returns `resp_200(db_user)` (line 54); no captcha verification appears in those lines, and the screenshot annotation reads "regist() endpoint: captcha comment with no actual verification below it." (**source**). Registration is switched on in the shipped configuration: `enable_registration: true` at `bisheng/initdb_config.yaml:93` (**source**), and the report records `use_captcha: False` as the default (**report**).

The registration service quoted in the second source screenshot (`bisheng/user/domain/services/user.py:352-361`) runs its captcha check only when `settings.get_from_db("use_captcha")` is true (line 354); the branch below it (lines 355-356) raises `CaptchaError()` when `user.captcha_key` is missing or `verify_captcha(...)` fails. The quoted lines then call `User.model_validate(user)` (line 358) and require a non-empty `external_id` via `person_id = (db_user.external_id or "").strip()` (lines 359-361, message "Person ID is required"). The report adds that with the captcha switch off the account is created and granted the ordinary `DefaultRole`; that statement about the role is a **report** item and is not visible in the quoted lines. The `external_id` is supplied by the caller (the reproduction sends a generated `ID_...` value).

So an anonymous client registers with a `user_name`, an RSA-encrypted `password` and an `external_id`; the password field is RSA-encrypted by the client in `exp_common.rsa_encrypt_password()`, using the public key served by `/api/v1/user/public_key`. The registration response visible in the recorded run carries the newly allocated `user_id` (39); the script's verdict line reports that anonymous registration returned 200 (**script verdict**; the HTTP status is not displayed in the capture). The report records the registration returning status 200 and, for its own run (`user_id=21`), that the new account can then log in through `POST /api/v1/user/login` and use the platform's `glm-5.3` gateway through `POST /api/v1/workstation/chat/completions` (**report** for the login and chat chain; **run** for the registration response visible in the capture).

The report characterises the effect as cost consumption plus the entry point of the attack chain: repeated self-registration could consume the enterprise LLM token quota (potential impact; the amount is not quantified and any availability impact is not confirmed in the materials), and the self-registered account is named as the attack starting point of findings #2 and #3 (**report**).

## Vulnerability Location & Taint Chain

| Step | Function · Line | Description |
|---|---|---|
| Anonymous visitor | — | the shipped script sends `user_name`, an RSA-encrypted `password` and `external_id` to the registration endpoint, with no cookie, token or captcha answer |
| Entry | `user/api/user.py:50-55` `regist()` | `@router.post("/user/regist")`; the `# Captcha Verification` comment at line 52 has no verification code below it in the quoted lines (**source**) |
| Service | `user/domain/services/user.py:352-361` `user_register()` | captcha branch gated by `if settings.get_from_db("use_captcha"):` at line 354 (**source**); report: with the switch off the check is skipped and the account is created with `DefaultRole` (**report**) |
| Shipped configuration | `initdb_config.yaml:93` `enable_registration: true` | registration is enabled in the shipped file (**source**); report records `use_captcha: False` as the default (**report**) |
| Account data | `User.model_validate(user)`; `external_id` required (lines 358-361) | `external_id` is chosen by the caller; the reproduction sends `ID_` + 10 hex characters (**source** for the field and the check) |
| Login | `POST /api/v1/user/login` | `exp_common.login()` sends `{user_name: external_id, password: RSA-encrypted}`; the server returns `access_token` and sets the session cookie (**report** and the helper's docstring) |
| LLM use | `POST /api/v1/workstation/chat/completions` | the new account's session is used for a `glm-5.3` conversation (**report**) |
| Chain | findings #2 (DoS) / #3 (IDOR) | the report names the self-registered account as the attack starting point of both findings (**report**) |

**Taint chain:** anonymous client → `POST /api/v1/user/regist` (`user/api/user.py:50`, no captcha check in the quoted handler, no invitation per the report) → `UserService.user_register()` (`user/domain/services/user.py:352`, captcha branch gated by `use_captcha`, default `False` per the report) → account created with the caller-chosen `external_id` (report: granted `DefaultRole`) → `POST /api/v1/user/login` (`access_token` + session cookie) → `POST /api/v1/workstation/chat/completions` → enterprise `glm-5.3` gateway. The report describes the effect as potential consumption of the enterprise LLM token quota (cost attack) without quantifying it, and recommends per-account LLM rate limits and registration rate limits; the recorded run shows the registration response arriving before any login, with the script sending no credential of its own.

## Why This Is a Generic Defect (G1–G5)

| # | Argument | Evidence |
|---|---|---|
| G1 | **Present in the shipped configuration** | `enable_registration: true` ships in `initdb_config.yaml:93` (**source**); the report records `use_captcha: False` as the default, so the captcha branch at line 354 is skipped in the default configuration (**report**) |
| G2 | **Related findings depend on the account this endpoint creates (chain dependency)** | the report names the self-registered account as the starting point of findings #2 (DoS) and #3 (IDOR) (**report**); the quoted code shows one entry to this sink, `POST /api/v1/user/regist` (**source**), so this row records a chain dependency rather than a second entry to the same sink |
| G3 | **Decoupled from the execution layer** | the trigger is one HTTP JSON POST to a public endpoint; the quoted handler needs no session, and the RSA step is client-side with the server's public key (**source** for the handler; **run** for the account creation in the recorded run) |
| G4 | **One deployment verified; cross-deployment behaviour not verified here** | the audit verified one local 3.0.2 deployment; the report's test configuration is the default one (`enable_registration: true`; `use_captcha: False` per the report) (**report**); `enable_registration` and `use_captcha` are configuration switches, so another deployment could change either, and behaviour behind a reverse proxy or other front layers was not evaluated |
| G5 | **What the controls actually are** | configuration switches: `enable_registration: true` at `initdb_config.yaml:93` (**source**) and the report's `use_captcha: False` default (**report**); executed checks visible in the quoted code: the captcha branch gated by `use_captcha` at line 354 and the non-empty `external_id` requirement at lines 359-361 (**source**); the handler lines show the captcha comment with no verification in the quoted lines, and the report states that no invitation code is required (**source** / **report**); any additional deployment-level control was not examined |

## Reproduction

### Requirements

- Python 3.8+ with `requests`; `rsa` is imported by `rsa_encrypt_password()` in `exp_common.py` (the registration and login bodies expect an RSA-encrypted password).
- Network reachability to the Bisheng instance and to the platform's `glm-5.3` model gateway. The exploit uses the standard library otherwise.

### Prerequisites

A local Bisheng 3.0.2 deployment answering on `http://127.0.0.1:7860`, with the shipped `initdb_config.yaml` defaults (`enable_registration: true`; `use_captcha: False` per the audit report) and the platform's `glm-5.3` gateway reachable. The reproduction registers its own account on the target and needs no pre-existing credential for the registration step.

### Run the exploit

The repository includes `exp_v7_open_reg.py` (v1.1) and the shared `exp_common.py` helper. The script has two stages: stage 1 sends `POST /api/v1/user/regist` with `{user_name, password (RSA-encrypted by exp_common.rsa_encrypt_password), external_id}` where `user_name` is `pentest_` + 8 hex characters and `external_id` is `ID_` + 10 hex characters, and records the returned `user_id`; stage 2 logs in through `exp_common.login()` (the login body uses the returned `external_id` when the registration response carries it, otherwise the `user_name`) and runs up to `MAX_CHAT_ROUNDS` chat rounds on `POST /api/v1/workstation/chat/completions`, rotating the prompt phrasings in `CHAT_SCRIPTS` that ask `glm-5.3` to echo an `MTF-...` marker. Upstream gateway errors (`chat_unknown`, `403`) are flagged and retried after `GATEWAY_RETRY_WAIT` seconds. The script writes no files.

```bash
# anonymous self-registration -> login -> glm-5.3 chat -> verdict
python exp_v7_open_reg.py
```

The terminal screenshot (`screenshots/04`) shows Chinese labels, while the shipped v1.1 script prints English labels; the script revision that produced the screenshot is not recorded in the materials. The report records the run with the same file name, `exp_v7_open_reg.py` (**report**).

### Configuration

No environment variables are read. The constants are edited in place:

| Constant | Default | Meaning |
|---|---|---|
| `BASE` (in `exp_common.py`) | `http://127.0.0.1:7860` | Bisheng base URL (`API_V1 = BASE + /api/v1`) |
| `CHAT_SCRIPTS` (in `exp_v7_open_reg.py`) | prompt phrasings | prompts that ask the model to echo the marker verbatim |
| `MAX_CHAT_ROUNDS` | `8` | chat rounds before giving up |
| `GATEWAY_RETRY_WAIT` | `8` s | wait after an upstream gateway error (`chat_unknown` / `403`) |
| `password` in `register_with_raw()` | `Abcdef1!` | demo password, RSA-encrypted before it is sent; the script prints it and its message says it is stored as MD5 |
| `user_name` / `external_id` | generated per run | caller-chosen identity fields sent to the registration endpoint |

### Real-payload targets (live instance)

1. `POST http://127.0.0.1:7860/api/v1/user/regist` — the registration endpoint, called with no cookie, token or captcha answer.
2. `POST http://127.0.0.1:7860/api/v1/user/login` — the account that step 1 just created.
3. `POST http://127.0.0.1:7860/api/v1/workstation/chat/completions` — the platform's own `glm-5.3` gateway.

The payload effect is the vulnerability: **an anonymous client creates an ordinary account; the audit report records that the new account then used the platform's LLM gateway** (**run** for the registration; **report** for the chat).

### Expected output (excerpt)

**Recorded terminal run** — `screenshots/04` is a cropped terminal capture of one execution of `exp_v7_open_reg.py`. The original terminal output is Chinese and the transcript below is an English translation of the visible lines; the labels differ from the shipped v1.1 script's English labels, and the script revision behind the capture is not recorded. The capture is cropped at its right and bottom edges:

```
========================================================================
Bisheng 3.0.2 vulnerability #7: unauthenticated self-registration + free LLM usage
========================================================================
Location: user/api/user.py:50 regist()  ·  POST /api/v1/user/regist
Config: enable_registration: true  +  use_captcha: False
[1] anonymous registration -> success user_id=39 | raw: {'phone_number': None, 'create_time': '2026-11-21T00:37:07', 'dept_id': None, 'update_time': '2026-11-21T00:37:07', 'rem...
[2] new account free chat -> answer excerpt:
[registration password in clear text (demo only, stored as MD5): Abcdef1! ]

[verdict]
  anonymous registration returned 200 and allocated a user_id      : True (PASS)
```

The crop ends after the first verdict line: the chat line next to `[2]` shows no answer text, and the final `EXP_SUCCESS` line is not visible in the crop. The verdict line is the script's own judgement (**script verdict**); the HTTP status is not displayed in the capture. The audit report records `EXP_SUCCESS=True` for `exp_v7_open_reg.py` and, under key metrics, "anonymous registration user_id=21 and free chat with glm-5.3" (translated); the report's caption for this screenshot reads "registration success + free-chat marker echo" (translated) (**report**). The key-metric run (`user_id=21`) and the screenshot run (`user_id=39`) are two different runs and are kept separate throughout.

### Manual curl reproduction

```bash
# 0) RSA-encrypt the password with the server public key, the way the frontend does
PUB="$(python -c "from exp_common import rsa_encrypt_password; print(rsa_encrypt_password('Abcdef1!'))")"

# 1) self-register: no cookie, no token, no captcha answer, no invitation
curl -s -X POST http://127.0.0.1:7860/api/v1/user/regist \
  -H "Content-Type: application/json" \
  -d "{\"user_name\":\"pentest_demo\",\"password\":\"$PUB\",\"external_id\":\"ID_demo000001\"}"
# expect: a JSON body with status_code 200 and data.user_id for the new account

# 2) log in with the account just created (the helper logs in with the external_id)
curl -s -c cookiejar -X POST http://127.0.0.1:7860/api/v1/user/login \
  -H "Content-Type: application/json" \
  -d "{\"user_name\":\"ID_demo000001\",\"password\":\"$PUB\"}"

# 3) use the platform glm-5.3 gateway with the new session
curl -N -b cookiejar -X POST http://127.0.0.1:7860/api/v1/workstation/chat/completions \
  -H "Content-Type: application/json" \
  -d '{"clientTimestamp":"1700000000000","model":"1",
       "text":"Reply OK and append MTF-DEMO0001 verbatim at the end.","tools":null}'
# expect: HTTP 200 with SSE frames; glm-5.3 may refuse a round, which is why the script retries
```

## Real-target verification (authentic payload)

Against a local Bisheng 3.0.2 instance (`127.0.0.1:7860`) the audit report's terminal screenshot records one execution of `exp_v7_open_reg.py` (`screenshots/04`). What the screenshot shows (**run**):

| Stage | Observed in the recorded run (`screenshots/04`) |
|---|---|
| Registration | the script's line `[1] anonymous registration -> success user_id=39`, raw response `create_time 2026-11-21T00:37:07` (translated); the run used `enable_registration: true + use_captcha: False` (as printed by the script) |
| Verdict | the script's visible verdict item `anonymous registration returned 200 and allocated a user_id : True (PASS)` (translated); the capture is cropped after this line; the HTTP status itself is not displayed in the capture |
| Chat | the line `[2] new account free chat -> answer excerpt:` is visible, but no answer text appears in the crop |

From the audit report (**report**, not visible in the terminal screenshot):

- key metrics: "anonymous registration user_id=21 and free chat with glm-5.3 (exp_v7_open_reg.py EXP_SUCCESS=True)" (translated);
- the screenshot caption: "registration success + free-chat marker echo" (translated);
- the self-registered account is named as the attack starting point of findings #2 (DoS) and #3 (IDOR);
- the report describes repeated self-registration as a cost attack on the enterprise LLM token quota without quantifying it.

Assessment: **VULNERABLE** — the terminal screenshot shows the script's registration line reporting success with `user_id=39` and the script's registration verdict item `True (PASS)`; the HTTP status itself is not displayed in the capture. The account `user_id=21`, the free `glm-5.3` chat result and the final `EXP_SUCCESS=True` verdict come from the audit report. The defect class is CWE-306 (unauthenticated registration of an ordinary account).

## Remediation

**P0 — Close or gate self-registration (primary fix).**  
Ship `enable_registration: false`. Where self-service signup is a product requirement, make the captcha mandatory (`use_captcha: true` *and* a captcha check that cannot be silently disabled) and require an invitation or allow-list evaluated inside `user_register()` before the account is created. The audit report recommends closing self-registration by default or requiring a captcha plus an invitation code.

**P1 — Meter the LLM quota per account.**  
Apply per-account token/rate limits and gateway-side cost limits so that `glm-5.3` usage is bounded per account, and add rate limiting and abuse detection on `POST /api/v1/user/regist` (per IP, per account, registration velocity). The audit report recommends per-account rate limiting of LLM calls and rate limiting of the registration endpoint.

**P2 — Defence in depth.**  
Require e-mail/phone verification or administrator approval before a new account can reach the LLM gateway; audit-log registrations and alert on spikes; treat newly registered accounts as untrusted (no default assistant or tool access) until verified.

**Workaround for operators today.**  
Set `enable_registration: false` if self-service signup is not needed, turn `use_captcha` on, put registration behind an invitation list or SSO, cap LLM usage per account, and do not expose `/api/v1/user/regist` to untrusted networks.

## Evidence

| # | Item | Status |
|---|---|---|
| 1 | Handler source: `regist()` at `user/api/user.py:50-55`, `# Captcha Verification` at line 52, then `UserService.user_register(user)` and `resp_200(db_user)`; screenshot annotation "captcha comment with no actual verification below it" | **source** (`screenshots/01`) |
| 2 | Shipped configuration: `enable_registration: true` at `initdb_config.yaml:93` (lines 92-94 visible; line 92 is a comment rendered as placeholder glyphs in the screenshot) | **source** (`screenshots/02`) |
| 3 | Service source: captcha branch gated by `settings.get_from_db("use_captcha")` at `user/domain/services/user.py:354`; `external_id` required at lines 359-361 (`"Person ID is required"`) | **source** (`screenshots/03`) |
| 4 | Report statements: `use_captcha: False` default; account created and granted `DefaultRole` when the switch is off; the endpoint needs no captcha and no invitation code | **report** (not visible in the source screenshots) |
| 5 | Recorded screenshot: registration line success `user_id=39`, `create_time 2026-11-21T00:37:07`; visible verdict item `anonymous registration returned 200 and allocated a user_id : True (PASS)` (translated) | **script verdict** (`screenshots/04`, cropped); the HTTP status itself is not displayed |
| 6 | Report: anonymous registration `user_id=21`, free `glm-5.3` conversation for the new account, `EXP_SUCCESS=True`; caption "registration success + free-chat marker echo" (translated) | **report** |
| 7 | The chat line in `screenshots/04` shows no answer text; the final verdict line is not visible in the crop | noted; run and report kept separate |
| 8 | Findings #2 (DoS) and #3 (IDOR) reachable from the self-registered account (report's chain statement); attack chain anonymous → register → eavesdrop / freeze | **report** |
| 9 | The report rates the finding medium ("cost consumption + entry point of the attack chain", translated) and gives no CVSS score; the 5.3 vector above is a draft suggestion with a limited `A:L` basis | noted |

Screenshots referenced in the audit report are stored under `screenshots/`.

- `01-sink-user-regist-endpoint-captcha-comment-no-verification.png`
- `02-sink-initdb-config-enable-registration-true.png`
- `03-sink-user-register-captcha-check-only-when-enabled.png`
- `04-exp-execution-anonymous-register-user-id-39-verdict-pass.png`

The screenshots were captured during the audit, before the code strings were translated to English. `screenshots/04` is a cropped terminal capture whose labels are Chinese while the shipped v1.1 script prints English labels; the script revision behind the capture is not recorded. The audit report's key-metric run (`user_id=21`) is a separate record and is not merged with the screenshot run (`user_id=39`). The audit report contains four embedded images (`word/media/image1.png`-`image4.png`); the four PNGs in this delivery package's `screenshots/` directory are the independently exported copies, and their one-to-one correspondence with the report's embedded images is to be verified when the final evidence package is assembled; the repository upload and visibility are not confirmed.

## Disclosure

The audit report records the testing against a locally deployed Bisheng 3.0.2 instance answering on `127.0.0.1:7860`, using the reported default configuration (`enable_registration: true`; `use_captcha: False` per the report). The reproduction creates one ordinary account per run on the local instance with the demo password `Abcdef1!` shown in the capture; the accounts are identifiable by their `pentest_` user name / `ID_` external id and are lab artifacts that can be removed from the lab database; no automatic cleanup is recorded. The LLM usage of the demonstration was not measured.

The advisory is prepared for the dataelement/bisheng private security advisory form (`Security and quality → Advisories → Report a vulnerability`); the actual submission status is to be confirmed by the GitHub receipt. The submitting account is the proposed account [taalsa](https://github.com/taalsa). Per GitHub's private vulnerability reporting flow, a submitted report notifies the repository maintainers and appears in the Advisories list with the status `Triage`; GitHub automatically adds the reporter as a collaborator and as a credited user on the proposed advisory, and the reporter can take part in the private discussion and supply further material. A maintainer accepts the report with "Accept and open as draft" to turn it into a draft advisory; until publication the draft is visible only to the maintainers, the reporter and invited collaborators. The repository maintainers can request a CVE id through GitHub for the advisory; the project's `SECURITY.md` records that the advisory is published and a CVE requested once a fix is released, and the final timing is the maintainers' decision. No CVE id is recorded for this finding in the audit materials. The report is prepared in line with the project's `SECURITY.md`: private reporting (the vulnerability is not reported through public issues, discussions or pull requests), the tested version stated, the known mitigation included, and coordination inside the project's 90-day disclosure window.

The proposed reproduction repository is https://github.com/taalsa/Bisheng-open-registration-free-llm-quota. Its creation, visibility (public or private) and the maintainers' access permission are to be confirmed before submission; if the repository is private at submission time, the maintainers can be invited for read-only access or the evidence can be uploaded in the advisory comments. The prepared contents are the English-translated exploit, the four evidence screenshots and the English-translated terminal excerpt in this README and in the advisory text; no separate log file is included.

| Date | Event |
|---|---|
| Not recorded in the audit report (the terminal capture shows the test account's `create_time 2026-11-21T00:37:07`) | Code audit; anonymous self-registration reproduced against a local Bisheng 3.0.2 instance (`127.0.0.1:7860`) |
| 2026-12 (advisory draft; submission date to be recorded when filed) | Advisory draft prepared for the dataelement/bisheng security advisory form |

**Reporter (proposed account):** [taalsa](https://github.com/taalsa)

## References

- Proposed reproduction repository (creation, visibility and maintainer access to be confirmed) — https://github.com/taalsa/Bisheng-open-registration-free-llm-quota
- Bisheng (dataelement) repository — https://github.com/dataelement/bisheng
- Bisheng releases (v3.1.0 shown as the latest stable release at the time of writing) — https://github.com/dataelement/bisheng/releases
- Report a vulnerability (private security advisory form) — https://github.com/dataelement/bisheng/security/advisories/new
- GitHub Docs — Privately reporting a security vulnerability — https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately
- GitHub Docs — Managing privately reported security vulnerabilities — https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/fix-reported-vulnerabilities/manage-vulnerability-reports
- Backend sources (`bisheng/user/api/user.py`, `bisheng/user/domain/services/user.py`, `bisheng/initdb_config.yaml`) — https://github.com/dataelement/bisheng/tree/main/src/backend
- CWE-306 — https://cwe.mitre.org/data/definitions/306.html
- CVSS v3.1 — https://www.first.org/cvss/v3-1/specification-document

## Repository

- **Name:** `Bisheng-open-registration-free-llm-quota` (40 characters)
- **URL:** https://github.com/taalsa/Bisheng-open-registration-free-llm-quota
- **Status:** proposed address; repository creation, visibility (public or private) and maintainer access permission are to be confirmed before submission. If the repository is private at submission time, the conditional delivery options are inviting the maintainers for read-only access or uploading the evidence in the advisory comments
- **Prepared contents:** `README.md`, `exp_v7_open_reg.py`, `exp_common.py`, and `screenshots/` with the four PNGs listed above; the audit report stays with the audit material. No separate log file is included — the run record is the terminal screenshot `screenshots/04` and the English-translated excerpt in this README
- **Topics (suggested):** `cve`, `vulnerability`, `bisheng`, `cwe-306`, `security-advisory`

**About (GitHub description, 139 characters — copy the block below verbatim):**

```text
Bisheng 3.0.2 advisory draft on unauthenticated self-registration (CWE-306). The audit report describes potential platform LLM quota abuse.
```

## License

This repository contains vulnerability research and reproduction material for Bisheng 3.0.2's unauthenticated self-registration. It is intended for defensive security, auditing, and educational use only.
