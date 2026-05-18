# IAAC DevOps Brief

> This document is the canonical DevOps brief for IAAC. **§0–12 is the engineering plan** (architecture, IP-protection, sprint sequencing, billing, subscription model, cross-cutting hard requirements). **§13 is the DevOps execution process** layered on top — the operational runbook for shipping §0–12 safely. Read end-to-end; the engineering and ops sections are interdependent. DevOps cannot execute §13 in isolation without the architectural context in §0–12 (kernel-first ordering, agent IP boundaries, Paddle choice, license-signing ceremony, etc.).

---

## 0. Guiding principle (north star)

> **Optimize for "can this survive enterprise procurement review?"** — NOT "can this demo fast?"

Sprint order is dictated by this. Kernel interception + sync verdict path (Sprint 0) is the product moat — it must be production-stable before any SaaS polish, billing UI, or marketing pages. A flashy dashboard with a bypassable agent fails procurement. A boring dashboard with an unbypassable agent passes.

## 1. Context

Today the repo is single-tenant MVP. To sell — especially into BFSI — three concerns must be solved at the architecture layer before they get re-litigated in every customer call:

1. **IP protection.** `backend/ml/` is ~14k lines of decision logic, attack rules, intent classifier, pipeline. None of it should live on a customer endpoint. Today the agent leaks IP at three import sites:
   - `iaac_agent/client.py:31` — `from backend.ml import DetectionResult`
   - `iaac_agent/sources/seccomp_source.py:41,66` — `from backend.ml.seccomp_enforcer import …`
2. **Sellable MVP.** Buyers need (a) paid signup, (b) curl-pipe-bash installer, (c) billing portal. Today an admin manually issues bootstrap JWT (`enrollment.py:39`) — not a sales flow.
3. **Subscription economics.** Per-agent count + per-event volume must be metered against a Stripe-managed plan and enforced at two hot paths: `events.ingest_event` and `agents.heartbeat`. Zero quota logic exists today.

`backend/app/api/routes/__init__.py` comment confirms the SaaS layer was intentionally stripped — this plan reinstates a leaner version.

---

## 2. What the agent IS (clarified)

**The agent is a hard kernel-level command interceptor — NOT a telemetry collector.**

Once installed, no command on the system can reach `execve` without first being adjudicated by the agent → cloud → verdict pipeline. The agent is the intermediate between every shell (bash, zsh, fish, sh, dash, ksh, /bin/python -c "os.system(…)", systemd ExecStart, cron, ssh ForceCommand, sudo, su) and the kernel.

| Layer | What it does | What blocks it from being bypassed |
|---|---|---|
| **eBPF LSM hook (`bpf_lsm/security_bprm_check`)** | Every `execve` syscall is trapped at the LSM layer before the kernel commits. Works system-wide, NOT shell-specific. | Linux 5.7+ LSM-BPF cannot be unloaded by non-root; agent loads at boot via systemd-init pre-target. |
| **seccomp_user_notif fallback** | For pre-5.7 kernels, agent installs a seccomp profile on PID 1 via systemd `SystemCallFilter=`; cgroup-v2 inheritance ensures every descendant inherits the filter (no shell can escape). | seccomp profile is locked once installed — even root cannot disable without kernel cooperation. |
| **Userspace agent (`/opt/iaac-agent`)** | LSM/seccomp event arrives via ringbuf → agent makes sync verdict call → returns ALLOW/DENY back to the kernel hook → hook commits or returns `EPERM`. | Agent runs as systemd unit with `ProtectSystem=strict`, `NoNewPrivileges=yes`, `CAP_BPF + CAP_SYS_ADMIN` only; killing the agent fails-closed (configurable). |
| **Bash DEBUG trap (legacy/cosmetic)** | Kept ONLY for nice user-facing error messages on block ("Command denied: …"). NOT relied on for enforcement. | Not in the trust path. |

**Trust-boundary rule:**

> **If a competitor with a copy of the file could replicate IAAC's detection product, the file does NOT ship to the endpoint.**

Equivalently: agent contains only kernel-interception primitives, transport, sync-verdict cache, and offline-degraded-mode local rules. Every authoritative classification verdict comes from the cloud. Local "fast-path" classifier in `iaac_agent_main.py:65-106` ships, intentionally weak (8 keyword buckets), used ONLY when cloud is unreachable. Authoritative re-scoring server-side at `detection_service.score_command` (events.py:155).

**No-bypass guarantees:**

1. **Cross-shell**: LSM-BPF + seccomp_user_notif intercept at the syscall level — they don't care if the user is in bash, zsh, fish, sh, dash, ksh, or python with `os.execvp`. All shells eventually call `execve(2)`.
2. **Privilege-escalated processes**: even root cannot bypass — LSM hooks fire before the kernel checks UID; seccomp filter is inherited via fork/clone/clone3, cannot be cleared post-install per kernel ABI (`SECCOMP_FILTER_FLAG_TSYNC`, `PR_SET_NO_NEW_PRIVS`).
3. **Non-shell exec paths**: `/usr/bin/python3 -c "import os; os.execvp('rm', ['rm','-rf','/'])"` triggers the same hook — DEBUG-trap-only solutions miss this.
4. **systemd units / cron / ssh ForceCommand**: still trap at execve. Agent receives them with `parent_process` populated (no shell intercept needed).
5. **Killing the agent**: systemd `Restart=always`. If userspace agent dies and no kernel response within `SECCOMP_NOTIF_TIMEOUT_MS` (default 1500ms), kernel hook applies the `agent_dead_fallback` policy — `fail_closed` for BFSI/Healthcare tenants, `fail_open` for SMB. Restart triggered immediately.
6. **Uninstalling the agent**: requires root + the systemd unit's `Restart=always` is overridden. Audit log records the uninstall action via auditd (also installed by the package). On next boot the package post-install reinstalls the LSM program (idempotent).

---

## 3. Agent installer

### 3.1 What ships (production agent bundle)

Path: `/opt/iaac-agent/`. Built as `.deb` (Debian/Ubuntu) + `.rpm` (RHEL/Rocky/Amazon Linux) via single PyInstaller spec, plus a separate Rust-built loader for the eBPF objects (eBPF must be compiled out-of-band).

```
/opt/iaac-agent/
├── bin/
│   ├── iaac-agent                # PyInstaller single-file Python daemon (userspace verdict broker)
│   └── iaac-loader               # Rust binary — loads + pins LSM-BPF programs at boot
├── bpf/
│   ├── execve_lsm.bpf.o          # LSM eBPF program (security_bprm_check)
│   ├── execve_tp.bpf.o           # tracepoint fallback for kernels < 5.7
│   └── seccomp_filter.bpf        # seccomp BPF bytecode (universal fallback)
├── lib/                          # bundled Python deps: httpx, websockets, pydantic, structlog, lru-cache
├── etc/
│   ├── agent.conf                # backend URL, fail-mode policy, cache TTL, feature flags
│   ├── license.jwt               # RSA-signed tenant license (issued at install)
│   └── server-pubkey.pem         # cloud signing pubkey (offline license verify)
├── share/
│   ├── iaac_bash_hook.sh         # cosmetic — for nice block messages
│   └── audit.rules               # auditd rule for uninstall-attempt detection
└── systemd/
    ├── iaac-loader.service       # runs at boot, BEFORE multi-user.target — installs LSM/seccomp
    └── iaac-agent.service        # userspace verdict broker, Restart=always, depends on iaac-loader
```

**Kernel interception components (the hard part):**

- `bpf/execve_lsm.bpf.o` — eBPF program attached to `lsm/bprm_check_security`. Linux ≥ 5.7. On every execve, sends a ringbuf event with `(pid, ppid, uid, comm, argv)` to userspace, blocks on `bpf_ringbuf_output` for the verdict reply (sync via per-CPU map keyed on event_id). Returns `0` (allow) or `-EPERM` (deny).
- `bpf/execve_tp.bpf.o` — fallback `tracepoint/syscalls/sys_enter_execve` for kernels < 5.7. Cannot block synchronously, so it raises a `seccomp_user_notif` event from userspace via the secondary seccomp filter.
- `bpf/seccomp_filter.bpf` — universal seccomp filter installed on PID 1 via systemd `SystemCallFilter=` so every descendant inherits it (cgroup-v2 + `PR_SET_NO_NEW_PRIVS`). Forwards execve to userspace via `SECCOMP_RET_USER_NOTIF`.
- `bin/iaac-loader` (Rust + libbpf-rs) — runs once at boot via `iaac-loader.service`, opens + verifies + pins the BPF programs to `/sys/fs/bpf/iaac/`. Pinning means even if `iaac-agent` userspace daemon dies, the kernel hooks remain active (they apply `agent_dead_fallback` policy until userspace returns).

Userspace Python agent sources (copied from today's repo into the PyInstaller binary):
- `iaac_agent/iaac_agent_main.py` — daemon entry; reads BPF ringbuf events, makes sync verdict call to cloud (with local LRU cache), writes verdict back to BPF map
- `iaac_agent/client.py` (rewritten — see strip list) — HTTP/WS client
- `iaac_agent/verdict_cache.py` (NEW) — in-process LRU keyed on `sha256(command + uid + cwd)`, TTL 5 min, capacity 10k. **First line of defense for sub-100ms p99.**
- `iaac_agent/iaac_preexec.py` — kept for cosmetic block messages on bash; NOT load-bearing
- `iaac_agent/ws_handler.py` — remote command WS (license-revoked broadcast)
- `iaac_agent/verdict_waiter.py` — async-future registry for in-flight cloud calls
- `iaac_agent/sources/{bash_history,auditd_source}.py` — kept as supplementary post-fact telemetry sources (auditd captures even commands the LSM somehow missed — defense in depth)

### 3.2 Strip-before-bundle (closes IP leaks)

| File | Current leak | Fix |
|---|---|---|
| `iaac_agent/client.py:31` | `from backend.ml import DetectionResult` | NEW `iaac_agent/types.py` with local `dataclass DetectionEvent`. Wire schema unchanged. |
| `iaac_agent/sources/seccomp_source.py:41,66` | `from backend.ml.seccomp_enforcer import …` | NEW `iaac_agent/seccomp_kernel.py` with vendored kernel-API constants + `install_filter` syscall wrapper only. The IAAC seccomp **policy** does not ship; agent forwards every notif to cloud. |
| `iaac_agent/iaac_agent_main.py:53-59` | Hard-coded keyword lists | Keep ONLY as `agent_dead_fallback` rules in `agent.conf` — used when cloud is unreachable AND BFSI tenant has opted into local-degraded HARDBLOCK mode. |
| `backend/ml/**` | Anything | NEVER ship. CI gate: `grep -r "backend\." iaac_agent/ && exit 1`. |
| Compiled BPF objects | Patterns embedded in BPF code? | BPF objects ship as opaque `.o` files. They contain only event-forwarding logic (read execve args, send to userspace, await reply). No detection patterns embedded. Safe. |

### 3.3 Per-customer install one-liner

`scripts/install-agent.sh` (existing, hard-codes BACKEND + bootstrap token) repurposed as a personalized one-liner generated by the dashboard at subscription time:

```bash
curl -fsSL https://iaac.example.com/install/<short-code>.sh | sudo bash
```

`/install/<short-code>.sh` rendered server-side. Each script embeds:
- `LICENSE_JWT=<rsa-signed JWT>` — tenant license, valid 30/365 days, claims: `org_id`, `plan`, `agent_quota`, `exp`, `iat`, `jti`
- `BACKEND=https://api.iaac.example.com`
- `ENROLL_TOKEN=<one-time>` — replaces today's bootstrap-token; bound to `org_id`, single-use
- `CUSTOMER_ID_WATERMARK=<short-code>` — printed to `/var/log/iaac-agent.log` and embedded in `User-Agent: IAAC-Agent/1.0 (org=<short-code>)` so leaked binaries are traceable
- `INSTALL_VARIANT=deb|rpm|tarball` — auto-detected from `/etc/os-release`

Signing: **RS256** (NOT HS256 used today at `app/core/security.py:142-149`). Public key shipped at `/opt/iaac-agent/etc/server-pubkey.pem` so the agent verifies license expiry **offline** (degraded mode for up to 7 days when cloud unreachable, then fail-closed configurable).

### 3.4 Install method priority

1. **`.deb` / `.rpm`** built in CI from PyInstaller spec; hosted at `https://api.iaac.example.com/install/<distro>/<version>/iaac-agent.{deb,rpm}`. Repo signing key in install script.
2. **curl|bash signed tarball** for unsupported distros (verify before extract).
3. **Docker sidecar** for containerized customers — document API contract, not in MVP.

### 3.5 Sync verdict path — latency budget

Every execve must be adjudicated. The kernel hook blocks the syscall until userspace replies. Latency budget per execve:

| Stage | Target p99 | What happens |
|---|---|---|
| BPF ringbuf event → userspace | < 0.5 ms | kernel → agent |
| **L1 cache hit** (LRU on `sha256(cmd+uid+cwd)`) | < 1 ms | agent returns ALLOW immediately, never touches cloud |
| **L1 miss → cloud RTT** | < 80 ms | agent → cloud `events.ingest_event` (TIER1_TIMEOUT_MS=80, hard cap) |
| **Tier-2 escalation** | async — does NOT block | flagged `tier2_deferred=true`, cloud re-scores within 60 s, agent receives WS rescore message |
| Userspace → BPF reply | < 0.5 ms | agent → kernel |
| **Total cold (cache miss)** | **< 100 ms p99** | cold every time agent boots or cache evicted |
| **Total warm (cache hit)** | **< 5 ms p99** | majority of commands in steady-state — 95%+ hit-rate expected |

**Cache strategy** (`iaac_agent/verdict_cache.py`, NEW):
- Key: `sha256(command_normalised + uid + cwd_basename)`. Normalisation = `_normalize_bypass` ported from `backend/ml/classifier.py:67-100` (already evasion-aware).
- Value: `(decision, expires_at, server_event_id)`.
- TTL: 5 min for ALLOW, never cached for BLOCK/REVIEW (always re-asked, since policy may change).
- Eviction: LRU 10k entries.
- Invalidation: on WS `command.rescored` (server downgraded or upgraded) or `policy.changed`, agent flushes cache for the affected command hashes.
- **Privacy**: cache is in-memory only, wiped on agent restart, never persisted to disk.

**Network failure handling** (degraded mode):

| Cloud reachable? | Cache hit? | Decision |
|---|---|---|
| YES | YES | use cached |
| YES | NO | sync call (≤80 ms) → cache result |
| NO (timeout > 80 ms) | YES | use cached + log "stale" flag |
| NO | NO | apply `agent_dead_fallback` policy from `agent.conf`: <br>• `fail_open_alert` (SMB default): ALLOW + raise local alert + queue event for replay when cloud returns <br>• `fail_open_local_rules` (mid-tier): run local lightweight rules; HARDBLOCK matches → DENY, else ALLOW + queue <br>• `fail_closed` (BFSI/Healthcare opt-in): DENY everything not in a static allow-list (`/usr/bin/ls`, `/usr/bin/cd`, etc.) |

Replay queue (`iaac_agent/replay_queue.py`, NEW): SQLite-backed disk queue, capped at 1 GB. Drains FIFO when cloud returns. Events keep their original timestamps so audit log timeline is correct.

---

## 4. SaaS control plane

Five tiers. Reuse today's code; add only what's missing.

### 4.1 Data plane (events ingest, scoring, alerts)

**Reuse:** `routes/events.py`, `services/detection_service.py`, `routes/agents.py:54` heartbeat, `routes/{approvals,alerts,audit}.py`, `websocket/ws_manager.py`, all of `backend/ml/**`.

**Add:**
- `org_id` injection on every `CurrentAgent` and `CurrentAdmin` (§5.4)
- Quota check at `events.py:141` and `agents.py:54`
- `(org_id, timestamp)` index on `events`, `alerts`, `heartbeats`. Range-partition by `org_id` once volume justifies — MVP does not need partitioning yet.

### 4.2 Control plane (admin dashboard, RBAC, settings)

**Reuse:** `auth.py`, `users.py`, `dashboard.py`, `rules.py`, `sessions.py`. `core/dependencies.py:80-90` `require_role` extends naturally to `require_role_in_org`.

**Add:**
- `super_admin` role (cross-tenant operator view — billing exceptions, license revocation, support)
- New routes (NEW under `backend/app/api/routes/`):
  - `organizations.py`
  - `billing.py`
  - `licenses.py`
  - `usage.py`
  - `webhooks.py`
  - `install.py`

### 4.3 Engine (proprietary, untouched)

`backend/ml/**` stays where it is. **One add:** per-tenant semaphore around the thread pool in `detection_service.py:25` so noisy tenants can't starve quiet ones.

### 4.4 Billing (NEW) — **Paddle as Merchant of Record (single global rail)**

Sellable internationally to BFSI / Healthcare. Founder is India-based; buyers will be in 20+ countries. **Choose Paddle as the single payment + tax rail.**

**Why Paddle (MoR) is the right choice for an India-based international SaaS seller:**

| Concern | Stripe + Stripe Tax | Paddle (MoR) | LemonSqueezy | Razorpay |
|---|---|---|---|---|
| Global VAT / GST / sales tax in 50+ jurisdictions | You register + remit in each jurisdiction yourself; Stripe Tax just calculates | **Paddle is the legal seller — they register, collect, remit. Zero tax-compliance work for you.** | Same MoR model (now Stripe-owned) | Indian INR only |
| Need to incorporate US / EU LLC | Yes, for USD payouts at scale | **No — Paddle pays you in INR directly via wire (T+7).** | No — same | N/A (India-domestic) |
| B2B enterprise invoicing (PO numbers, NET-30, custom tax IDs) | Manual setup | **Built-in. PO + NET-30 is one-click for BFSI buyers.** | Weaker on B2B | Strong for India only |
| Chargebacks / refunds / fraud | You handle | **Paddle handles** | Paddle handles | You handle |
| GDPR DPA (EU buyers will demand this) | You sign with each customer | **Paddle's DPA covers downstream — one DPA covers EU coverage.** | Same | Limited |
| Indian seller eligibility | Requires GST/IEC + RBI compliance for international USD | **Yes — Paddle onboards Indian sellers via wire.** | Same | India-only |
| Fees | 2.9% + $0.30 + Stripe Tax 0.5% ≈ 3.4% | **5% + $0.50** | 5% + $0.50 | 2% (INR only) |
| API quality | Best | Good (REST, signed webhooks) | Best | Good |

**Rationale.** The 1.5–2 % extra fee Paddle charges over Stripe is the right trade for an India-domiciled solo/small founder selling internationally. Without an MoR you must register for VAT in EU, GST in India + UK + AU + SG, and sales tax in 5+ US states the moment you cross the economic-nexus threshold — that is months of compliance work and ongoing accountant overhead. Paddle absorbs all of it. **Tax compliance is the wedge that kills international SaaS founders, not the fee delta.**

**India-domestic BFSI customers** (UPI / NetBanking / GST e-invoice mandates) **can still pay via Paddle** with cards, but if you land an Indian BFSI buyer who demands UPI + GSTIN-on-invoice → add `Razorpay` as a second-rail in v2. Do not premature-optimize for it now.

**Subscription product setup in Paddle:**
- 4 prices: `pilot` (free, 30-day), `standard`, `bfsi`, `enterprise` — created in Paddle dashboard, IDs stored in `Plan.paddle_price_id`.
- Trial period configured per-price in Paddle (no app-side trial logic needed).
- Tax behavior: `tax_inclusive=false` so listed prices are pre-tax (BFSI buyers expect this).
- Customer Portal hosted by Paddle: card update, plan upgrade/downgrade, cancel, invoice history — zero UI to build.

**Files:**
- `app/services/payment/paddle_service.py` — Paddle Billing API client (no official Python SDK; thin `httpx` wrapper).
  - `create_transaction(org, plan)` → returns hosted checkout URL
  - `create_customer_portal_session(org)` → returns hosted portal URL
  - `cancel_subscription(org, at_period_end=True)`
  - `verify_webhook(body, signature)` — HMAC-SHA256 against `paddle_webhook_secret`, canonicalisation per Paddle Billing v2 spec
  - `handle_webhook(event)` — dispatch by `event_type` (`subscription.created`, `subscription.activated`, `subscription.canceled`, `subscription.past_due`, `transaction.completed`, `transaction.payment_failed`)
- `app/api/routes/webhooks.py` — `POST /api/webhooks/paddle`. Idempotent via `PaymentEvent` dedup table keyed on Paddle `event_id`.
- `app/services/license_service.py` — RSA-sign tenant license JWT. Keys via env `LICENSE_PRIVATE_KEY_PATH` / `LICENSE_PUBLIC_KEY_PATH`.

**Compliance posture you commit to (one-time):**
- Sign Paddle Vendor Agreement (Indian entity with PAN + GSTIN, or sole-proprietor).
- DPDP Act 2023 (India) data-residency disclosure on signup page — store in `Org.dpdp_consent_at`.
- Customer DPA referencing Paddle's DPA — generated per signup, served at `/legal/dpa/<org_short_code>.pdf`.
- HIPAA BAA: Paddle does NOT process PHI (it processes payment metadata only) → no BAA needed for billing rail. PHI exposure is purely on your control plane → separate BAA template for Healthcare buyers, signed before they receive an install URL.

### 4.5 Admin ops

- Internal-only `super_admin` views: list orgs, suspend org, refund, view per-org usage.
- Stripe sync nightly job: reconcile `Subscription.status` against Stripe to catch missed webhooks.

---

## 5. Subscription architecture

### 5.1 New tables (additions to `backend/app/models/models.py`)

```python
class Organization(Base):
    id: UUID PK
    short_code: str(16) unique          # used in /install/<short-code>.sh
    name: str(255)
    billing_email: str(255)
    stripe_customer_id: str | None
    plan_code: str(32)                  # free | pilot | standard | bfsi | enterprise
    status: str(32)                     # trial | active | past_due | suspended | cancelled
    review_policy: dict | None          # JSONB — per-org override
    agent_quota: int
    monthly_event_quota: int
    trial_ends_at: datetime | None
    created_at, updated_at

class Plan(Base):
    code: str(32) PK                    # free | pilot | standard | bfsi | enterprise
    display_name: str(64)
    stripe_price_id: str(64)
    agent_quota: int                    # 0 = unlimited
    monthly_event_quota: int
    features: dict                      # JSONB — {"sso": true, "audit_export": true, ...}
    monthly_price_cents: int
    is_active: bool

class Subscription(Base):
    id: UUID PK
    org_id: FK organizations.id
    stripe_subscription_id: str(64) unique
    plan_code: FK plans.code
    status: str(32)
    current_period_start, current_period_end: datetime
    cancel_at_period_end: bool
    raw_payload: dict                   # last Stripe webhook body
    created_at, updated_at

class License(Base):
    id: UUID PK
    org_id: FK organizations.id
    jti: str(64) unique                 # JWT id — revocation lookup
    issued_at, expires_at: datetime
    revoked: bool default False
    revoked_at: datetime | None
    issued_to_install: str(64)          # short-code of install bundle

class UsageDaily(Base):
    org_id: FK organizations.id
    day: date
    events_count: int
    blocked_count: int
    review_count: int
    active_agents: int
    PRIMARY KEY (org_id, day)

class PaymentEvent(Base):               # webhook idempotency (Razorpay + Paddle)
    id: str(64) PK                      # provider event_id (razorpay or paddle)
    provider: str(16)                   # "razorpay" | "paddle"
    type: str(64)                       # provider event type
    received_at: datetime
    payload: dict
```

`Organization` adds:
- `country: str(2)`                    # ISO-3166 (e.g. "IN", "US"). Set at signup. Used for tax-rate display (Paddle does the actual collection).
- `paddle_customer_id: str | None`     # Paddle customer_id
- `paddle_subscription_id: str | None`
- `dpdp_consent_at: datetime | None`   # India DPDP Act 2023 consent timestamp
- `baa_signed_at: datetime | None`     # HIPAA BAA timestamp (Healthcare tenants only)

### 5.2 `org_id` FKs added to existing tables

Single Alembic migration `004_multi_tenant.py` (NEW):
- `agents.org_id`, `events.org_id`, `alerts.org_id`, `approvals.org_id`, `audit_logs.org_id`, `session_summaries.org_id` — all NOT NULL FK organizations.id
- `admins.org_id` NOT NULL except `super_admin` role (partial unique index)
- New indexes: `(org_id, timestamp)` on `events`, `(org_id, created_at)` on `alerts`
- Backfill: existing single tenant becomes synthetic `default_org` UUID

### 5.3 Paddle touch-points

| Event | Path | Effect |
|---|---|---|
| `POST /api/billing/checkout` | `routes/billing.py` | Call `paddle_service.create_transaction(org, plan)`. Return Paddle hosted-checkout URL. |
| `POST /api/billing/portal` | `routes/billing.py` | Call `paddle_service.create_customer_portal_session(org)`. Return Paddle hosted-portal URL (card update, plan change, cancel, invoice history). |
| `POST /api/webhooks/paddle` | `routes/webhooks.py` | Verify HMAC, dispatch to `paddle_service.handle_webhook`. Idempotent via `PaymentEvent` dedup. |
| Nightly cron | `app/core/background_tasks.py` | Reconcile each org's `Subscription.status` from `paddle_service.fetch_subscription(id)` to recover from any missed webhooks. |

State transitions mapped from Paddle webhook vocabulary:
- `trial → active` on `transaction.completed` + `subscription.activated`
- `active → past_due` on `subscription.past_due`
- `past_due → suspended` after 7-day grace (in-app)
- `* → cancelled` on `subscription.canceled`

### 5.4 License issuance + verification

**Sign (server-side, `license_service.py`):**
```python
sign_license(org_id, install_short_code, validity_days=30) -> license_jwt
  payload = {
    "iss": "iaac.cloud",
    "aud": "iaac-agent",
    "sub": org.short_code,
    "org_id": str(org.id),
    "plan": org.plan_code,
    "agent_quota": org.agent_quota,
    "exp": now + validity_days,
    "iat": now,
    "jti": uuid4().hex,
  }
  return RS256.sign(payload, private_key)
```
`jti` persisted in `licenses.jti` for revocation lookup.

**Verify at agent (offline, against bundled pubkey):**
- On boot, parse `/opt/iaac-agent/etc/license.jwt`, verify RS256 signature against `etc/server-pubkey.pem`, check `exp`. Expiry → degraded mode (queue events to disk, no scoring) for 7 days, then fail-closed (configurable).

**Verify at server (online, every ingest):**
- `dependencies.get_current_agent` (`backend/app/core/dependencies.py:96`) extended to validate agent's bound `org_id` against `License.revoked = false` and `License.expires_at > now`. Cached in Redis with 60s TTL to avoid hot-path DB hit.

**Revocation propagation:**
- Admin `DELETE /api/licenses/{id}` → `License.revoked=True` → invalidate Redis key → `ws_manager.broadcast_to_org(org_id, {"type":"license.revoked"})`.
- Agent `ws_handler.py` adds `_handle_license_revoked` → stops collection + exits.

### 5.5 Quota enforcement at hot paths

Reuse `resolve_policy` extension-point pattern. New `app/services/quota_service.py`:

```python
async def check_event_quota(org_id, db, redis) -> QuotaVerdict:
    # Atomic INCR in Redis: org:<id>:events:<YYYYMMDD>
    # Lazy DB sync hourly via background_tasks
```

**Inject:**
- `events.py:148` (top of `ingest_event`) — return 402 `QuotaExceededError` over hard cap. **Soft-fail at first**: still record event but mark `quota_overrun=true` in a new `Event` column for billing claw-back.
- `agents.py:67` (heartbeat) — count distinct `agent_id` last 24h; 402 if `> agent_quota`. License → 7-day grace (warn header `X-IAAC-Quota-Warning`) → enforce.
- `enrollment.py:62` — refuse new agents over quota; explicit 402 with `Retry-After`.

### 5.6 State machine — trial → active → past_due → cancelled

| State | Ingest | Heartbeat | Dashboard |
|---|---|---|---|
| `trial` | Full | Full | Banner "Trial ends in N days" |
| `active` | Full | Full | Normal |
| `past_due` | Full + warning header | Full + warning header | Banner "Payment failed — update card" |
| `suspended` | Drop event, agent gets 402 → degraded mode | 402 → license freeze | Read-only |
| `cancelled` | License revoked | Agent fail-closed at next heartbeat | Read-only, export-only |

All transitions logged via `audit_service.log_admin_action` with `target_type="org"`.

---

## 6. Migration sequence (5 sprints)

### Sprint 0 — Kernel-interception agent (this MUST land first; everything else depends on it)
**Output:** agent installed on a test VM intercepts every execve system-wide via LSM-BPF + seccomp; sync verdict path round-trips to cloud in < 100 ms p99; cache reduces warm-path to < 5 ms.

**Files added:**
- `iaac_agent/bpf/execve_lsm.bpf.c` — LSM eBPF C source (hand-written, compiled out-of-band by clang/llvm)
- `iaac_agent/bpf/execve_tp.bpf.c` — tracepoint fallback for kernels < 5.7
- `iaac_agent/bpf/seccomp_filter.c` — universal seccomp filter
- `iaac_agent/loader/` — Rust + libbpf-rs loader binary (installs + pins BPF programs at boot)
- `iaac_agent/verdict_cache.py` — in-process LRU
- `iaac_agent/replay_queue.py` — SQLite-backed offline queue
- `iaac_agent/agent_dead_fallback.py` — local degraded-mode policy
- `iaac_agent/types.py` (replaces `from backend.ml import DetectionResult`)
- `iaac_agent/seccomp_kernel.py` (replaces `from backend.ml.seccomp_enforcer import …`)

**Files modified:**
- `iaac_agent/iaac_agent_main.py:292` — restructured around BPF ringbuf event loop
- `iaac_agent/client.py:31` — drop `backend.ml` import
- `iaac_agent/sources/seccomp_source.py:41,66` — local kernel constants
- `backend/app/api/routes/events.py:148` — explicit sync-verdict response shape (must include `decision`, `cache_ttl`, `policy_mode`); reduce TIER1_TIMEOUT_MS to ≤80ms hard cap
- `backend/app/services/detection_service.py:25` — per-tenant semaphore (avoid noisy-tenant starvation under sync load)

**CI gate added:** `grep -r "backend\." iaac_agent/ && exit 1`

**Acceptance test:** on a fresh Ubuntu 22.04 VM, after `apt install iaac-agent`, run `rm -rf /tmp/foo` and verify (a) it runs (cache miss → cloud → ALLOW since /tmp is allowed), (b) `cat /etc/shadow` returns `EPERM` and a SOC alert appears, (c) killing the agent process triggers Restart=always within 1 s and `/etc/shadow` block continues to fire (kernel hook stays loaded via pinning).

### Sprint 1 — Multi-tenant foundation
**Output:** every existing query is org-scoped; default-org backfill; `super_admin` role.

**Files modified:**
- `backend/app/models/models.py` — add `Organization`, `Plan`, `Subscription`, `License`, `UsageDaily`, `StripeEvent`, `org_id` FKs
- `backend/migrations/versions/004_multi_tenant.py` (NEW) — schema + default-org backfill
- `backend/app/core/dependencies.py:51-77` — `get_current_admin` returns `org_id`; `get_current_agent` looks up `agent.org_id`
- All `backend/app/api/routes/*.py` — every `select(Event|Agent|Alert)` filter gains `.where(... .org_id == current["org_id"])`
- `backend/app/policy/review_policy.py:105` — `resolve_policy` finally consults `Organization.review_policy` and `Agent.review_policy`
- `backend/seed_super_admin.py` — also seed default org

### Sprint 2 — Stripe + billing
**Output:** signup → choose plan → Stripe checkout → org_id assigned → trial starts.

**Files added:**
- `backend/app/services/payment/paddle_service.py`
- `backend/app/services/{license_service,quota_service}.py`
- `backend/app/api/routes/{organizations,billing,webhooks,usage}.py`
- `frontend-next/app/billing/*` (NEW UI screens — country at signup, plan picker, redirect to Paddle hosted checkout)

**Files modified:**
- `backend/app/api/routes/__init__.py:30` — register new routers
- `backend/app/core/config.py` — `paddle_api_key`, `paddle_webhook_secret`, `paddle_environment` (sandbox|production), `license_private_key_path`, `license_public_key_path`, plan defaults
- `backend/app/core/background_tasks.py` — Paddle nightly reconcile + UsageDaily rollup

### Sprint 3 — Installer pipeline + license-bound agent
**Output:** dashboard generates customer-specific install URL → curl|bash installs agent (with kernel hooks from Sprint 0) → agent enrolls with license → events flow.

**Files added:**
- `iaac_agent/license_verifier.py` — RSA verify against bundled pubkey
- `packaging/iaac-agent.spec` (PyInstaller), `packaging/{deb,rpm}/`
- `packaging/postinst.sh` — runs `iaac-loader install`, enables systemd units, runs first-time enrollment using embedded license
- `scripts/build-agent.sh` (CI — compiles BPF, builds Rust loader, builds Python binary, signs all)
- `backend/app/api/routes/install.py` — serves `/install/<short-code>.sh` rendered from template

**Files modified:**
- `iaac_agent/iaac_agent_main.py:292` — read `/opt/iaac-agent/etc/license.jwt`, verify, attach as `X-IAAC-License` header
- `backend/app/api/routes/enrollment.py:62` — verify license header before enroll; bind agent.org_id from license
- `scripts/install-agent.sh` — refactored to template, embeds license

### Sprint 4 — Quota enforcement + revocation
**Output:** quotas enforced on ingest/heartbeat; license revocation propagates over WS within 60s.

**Files modified:**
- `backend/app/api/routes/events.py:148` — quota check
- `backend/app/api/routes/agents.py:67` — agent count quota
- `backend/app/api/routes/enrollment.py:62` — agent count quota
- `backend/app/core/dependencies.py:96` — Redis-cached license/subscription lookup
- `backend/app/websocket/ws_manager.py` — `broadcast_to_org(org_id, payload)`
- `iaac_agent/ws_handler.py:74` — handle `license.revoked`, `quota.suspended`

**Files added:**
- `backend/app/core/redis.py`
- `backend/app/services/usage_aggregator.py`

**End of Sprint 4:** customer signs up, pays, installs, hits quota, gets cancelled, agent stops scoring within 60 s. Full SaaS.

---

## 7. Existing files to reuse

| Capability | Reuse | Why |
|---|---|---|
| Per-agent policy override | `app/models/models.py:153` (`Agent.review_policy` JSONB) | Already in schema. Sprint 1 wires into `resolve_policy`. |
| Resolver extension point | `app/policy/review_policy.py:105-122` | Signature already accepts `agent_id`, `org_id`, `command`, `intent`. Just fill the body. |
| Event policy snapshot | `app/models/models.py:236` (`Event.review_policy_snapshot`) | Per-event audit trail across plan changes — free. |
| Audit logging | `app/services/audit_service.py:29-49` | Add `target_type="org|subscription|license"` + new `AuditAction.SUBSCRIPTION_CHANGED`. |
| JWT primitives | `app/core/security.py:142-149` (`create_agent_token`) | Pattern reused for license JWT but switch RS256. Add `create_license_token` alongside. |
| Token hashing | `app/core/security.py:55-69` | Reused unchanged for license `jti` lookups. |
| Bootstrap-token model | `app/api/routes/enrollment.py:39-55` | Replace at API layer (now driven by license-embedded `enroll_token`); keep JWT machinery underneath. |
| Drift telemetry | `app/models/models.py:239-241` (`agent_decision`, `agent_risk_score`, `server_drift`) | Already capturing — exposes per-org drift dashboard for free. |
| Background-task scaffolding | `app/core/background_tasks.py` (referenced by `main.py:84`) | Add Stripe reconcile + UsageDaily aggregator here. |
| WS fan-out | `app/websocket/ws_manager.py` | Already has `broadcast(channel, payload)`; add `broadcast_to_org`. |

---

## 8. Risks

0. **Kernel-version fragmentation.** LSM-BPF requires Linux ≥ 5.7 with `CONFIG_BPF_LSM=y` and `CONFIG_LSM=...,bpf` in the kernel command line. Ubuntu 22.04, Debian 12, RHEL 9, Amazon Linux 2023 all support it. Older targets (Ubuntu 20.04, RHEL 8, Amazon Linux 2) fall back to the seccomp-cgroup-v2 path which is more invasive and slower. Mitigation: ship both, agent self-detects via `/sys/kernel/security/lsm`. Document the matrix; sales-qualify on kernel version before pilot.

1. **Latency floor for sync verdict.** 80 ms p99 cloud RTT requires same-region deployment (customer EU → IAAC EU pop, customer US → IAAC US pop, etc.). Mitigation: multi-region control plane (Sprint 4 stretch); sticky DNS routing per `Org.region` field; warn at signup if customer's geo doesn't match an available region.

2. **Cache poisoning.** If a malicious actor learns the cache key derivation (`sha256(cmd+uid+cwd)`) they could craft a benign-looking-then-evil command pair to slip through. Mitigation: cache key includes `parent_process` + `tty`; cache evicted on `policy.changed` WS event; cache TTL bounded at 5 min. Cache poisoning is bounded by the cache window.

3. **Paddle webhook race conditions.** Paddle re-delivers and may re-order. Mitigation: `PaymentEvent` dedup table keyed on Paddle `event_id`; handlers idempotent and order-independent — always re-read full subscription via `paddle_service.fetch_subscription(id)`, never trust webhook payload alone. Plus nightly reconcile job. Paddle webhook signature verified with HMAC-SHA256 (`paddle_webhook_secret`) using canonicalised payload per Paddle Billing v2 spec.

5. **License revocation lag.** WS may be disconnected when revoke fires. Mitigation: agent re-validates license on every heartbeat (60 s) via Redis-cached server check; cloud rejects events with revoked license at `dependencies.get_current_agent`. Worst case = heartbeat interval.

6. **Agent fail-mode on expired license (decided: fail-open + alert).** Bash DEBUG trap (`iaac_preexec.py:73`) already fail-opens on backend timeout. Confirmed default: fail-open with stderr warning + agent log alert + dashboard banner ("Agent <id> running degraded — license expired/invalid"). After `degraded_mode_grace_days=7` configurable per tenant in `agent.conf`, BFSI tenants can opt-in to fail-close. SMB pilots stay fail-open to avoid SSH-lockout support tickets.

7. **Multi-tenant DB row blow-up.** `events` + `heartbeats` is the bulk of writes. 100 tenants × 10 agents × 100 cmds/day = 100k rows/day (fine). 1000 × 100 × 1000 = 100 M rows/day (not fine on a single Postgres). Mitigation: Sprint 1 just adds `(org_id, timestamp)` indexes + 30-day TTL background job in `background_tasks.py`. Partitioning deferred to Sprint 5+. BFSI plan ships with longer retention + dedicated read-replica.

8. **PyInstaller binary size.** `client.py` deps (`httpx`, `websockets`, `pydantic`, `structlog`) + Python runtime ≈ 60-80 MB. Mitigation: accept it; alternative is 2 MB binary depending on system Python (more support burden).

9. **IP leakage via local classifier.** Keyword lists in `iaac_agent_main.py:53-59` are public anyway (`rm -rf /`, `mkfs`). Real IP is server-side (`backend/ml/rules/attack_rules.py` 1626 LOC, `intent_classifier.py` 731 LOC, `pipeline.py` 2894 LOC). CI grep guard prevents accidental imports.

10. **`super_admin` blast radius.** A super_admin can read events across tenants. Mitigation: every super_admin action through `audit_service.log_admin_action` with explicit `target_org_id` metadata; dashboard requires fresh re-auth before reading customer event content (TTL 5 min on a separate `super_admin_session_jti`).

---

## 9. Verification — end-to-end

```bash
# 1. Sign up (test mode)
curl -X POST https://api.iaac.test/api/auth/register \
  -d '{"email":"buyer@bank.com","password":"DemoPass1234"}'
# returns JWT bound to org_id=<new>

# 2. Subscribe via Stripe test card
POST /api/billing/checkout {"plan_code":"standard"}
# open returned URL, Stripe checkout with 4242 4242 4242 4242
# webhook fires → Subscription.status="active", Org.plan_code="standard"

# 3. Generate install URL
POST /api/licenses
# returns {"install_url":"https://api.iaac.test/install/abc123.sh"}

# 4. Install agent on test VM
curl -fsSL https://api.iaac.test/install/abc123.sh | sudo bash
# /opt/iaac-agent/etc/license.jwt present + valid
# systemctl status iaac-agent → active (running)

# 5. Generate event
ssh test-vm "rm -rf /tmp/foo"
# event visible at GET /api/events
# verdict returned within ~50 ms

# 6. Hit quota
loop 1100x: ssh test-vm "ls"   # standard plan = 1000 events/day
# 1001th event returns 402 with X-IAAC-Quota-Exceeded header
# Event row written with quota_overrun=true

# 7. Cancel
POST /api/billing/portal → cancel in Stripe
# webhook → Subscription.status="cancelled" → License.revoked=true
# within 60 s: agent receives WS license.revoked → degraded mode
# heartbeat → 401, journal: "license invalid"
# next bash command: DEBUG-trap fail-opens (degraded), event NOT scored
```

**Test files (NEW under `backend/tests/`):**
- `test_subscription_lifecycle.py` — full state machine via mocked Paddle webhook fixtures
- `test_license_signing.py` — RSA round-trip, expired-token rejection, revoked-jti rejection
- `test_quota_enforcement.py` — events 1..N at quota = N return 200; N+1 returns 402
- `test_org_isolation.py` — tenant A admin cannot read tenant B events (parametric over every list endpoint)
- `test_paddle_webhook_signature.py` — HMAC verification + replay-attack rejection

---

## 10. Critical files for implementation

- `backend/app/models/models.py`
- `backend/app/core/dependencies.py`
- `backend/app/policy/review_policy.py`
- `backend/app/api/routes/{events,enrollment,agents,__init__}.py`
- `backend/app/core/security.py`
- `backend/app/core/config.py`
- `backend/app/services/{audit_service,detection_service}.py`
- `backend/app/websocket/ws_manager.py`
- `iaac_agent/{client,iaac_agent_main}.py`
- `iaac_agent/sources/seccomp_source.py`

**New files (must add):**
- `backend/app/services/payment/paddle_service.py`
- `backend/app/services/{license_service,quota_service,usage_aggregator}.py`
- `backend/app/api/routes/{organizations,billing,licenses,webhooks,usage,install}.py`
- `backend/app/core/redis.py`
- `backend/migrations/versions/004_multi_tenant.py`
- `iaac_agent/{types,seccomp_kernel,license_verifier,verdict_cache,replay_queue,agent_dead_fallback}.py`
- `iaac_agent/bpf/{execve_lsm,execve_tp,seccomp_filter}.{c,bpf.o}`
- `iaac_agent/loader/` (Rust + libbpf-rs)
- `packaging/iaac-agent.spec`, `packaging/{deb,rpm}/`, `packaging/postinst.sh`
- `scripts/build-agent.sh`

---

## 11. Cross-cutting hard requirements (procurement-grade)

These apply to every sprint. CI gates enforce them.

### 11.1 Strict module boundaries (no circular imports)

Reorganize the repo NOW so future imports cannot drift. Top-level packages:

```
backend/
├── kernel_runtime/          # eBPF + seccomp + LSM build artefacts (ships in agent)
│   └── bpf/                 # *.bpf.c sources + compiled .bpf.o
├── agent_transport/         # wire schema + verdict protocol (shared agent ↔ cloud)
│   └── verdict_protocol/    # Pydantic models, signed-request helpers, nonce store
├── detection_engine/        # rename of backend/ml/* — proprietary IP, never imported by agent
├── org_scope/               # multi-tenant primitives: Organization, scoping decorators, RLS helpers
├── billing/                 # Paddle service, license_service, quota_service
├── app/                     # FastAPI surface — routes, dependencies, middleware (existing)
└── core/                    # config, security, logging, redis (existing)

iaac_agent/                  # endpoint binary — imports ONLY from agent_transport + kernel_runtime + own modules
```

**Import rules (CI-enforced via `pre-commit` + custom AST checker):**
- `iaac_agent/**` may import: `agent_transport/`, `kernel_runtime/` (compiled artefacts only), stdlib, vendored deps. **Never** `detection_engine/`, `app/`, `core/`, `billing/`, `org_scope/`.
- `detection_engine/**` may import: `agent_transport/` (verdict_protocol only), stdlib, ML deps. **Never** `app/` or `iaac_agent/`.
- `app/**` may import everything except `iaac_agent/`.
- `billing/**` and `org_scope/**` are leaf packages — no circular deps allowed.

### 11.2 Verdict protocol — versioned, shared, signed

`backend/agent_transport/verdict_protocol/v1.py` (NEW):

```python
class VerdictRequest(BaseModel):
    schema_version: int = 1
    nonce: str                    # monotonic per agent, server-side replay-window
    timestamp_unix_ms: int        # for clock-skew check (±60s)
    agent_id: UUID
    org_id: UUID                  # populated server-side from license, but echoed for audit
    command: str
    user: str
    cwd: str
    parent_process: str | None
    tty: str | None
    request_hash: str             # HMAC-SHA256(payload, agent_secret) — proof-of-possession

class VerdictResponse(BaseModel):
    schema_version: int = 1
    decision: Literal["ALLOW", "REVIEW", "BLOCK"]
    rule_id: str | None           # e.g. "IAAC-RS-001" — what fired (if any)
    policy_version: str           # e.g. "v2026-05-08T12:00:00Z" — frozen rule-pack version
    cache_ttl_s: int              # 0 = do not cache; ALLOW typically 300; BLOCK never cached
    server_event_id: UUID         # for audit replay
    response_signature: str       # RS256(decision + rule_id + policy_version + nonce, server_priv)
```

Both agent and cloud import from `agent_transport/verdict_protocol/v1` — **single source of truth**. Bumping `schema_version` is a coordinated migration.

### 11.3 Replay-attack protection

- Agent maintains `monotonic_nonce` counter, persisted to `/var/lib/iaac-agent/nonce`. Bumped per request. Server tracks `(agent_id, last_nonce_seen)` in Redis with 24h TTL. Stale nonce → 401 + structured rejection in audit log.
- `request_hash = HMAC-SHA256(canonical(payload), agent_secret)` — agent_secret is sealed in license JWT (`license.agent_secret` claim, ephemeral per-license). Replays from a leaked HTTP body fail because nonce already burned.
- Server response signed with cloud RSA private key; agent verifies before applying — defends against MITM verdict tampering.

### 11.4 Audit-chain hashing (tamper-evident)

Every `Event` and `AuditLog` row gets two new columns:

```python
previous_hash: str | None        # SHA256 of the prior row in (org_id) chain; NULL for genesis row
current_hash: str                # SHA256(previous_hash || canonical_serialize(self))
```

Append-only writer (`backend/org_scope/audit_chain.py`, NEW):
- Per `org_id` chain. Serial writes via per-org Postgres advisory lock so the prior_hash lookup races are eliminated.
- Genesis row written at org creation.
- Regulator export endpoint `GET /api/audit/export?from=&to=&format=jsonl` includes a `--verify` mode that re-hashes the chain — any tamper breaks the chain at exactly the row that was modified.

BFSI buyers value this far more than they cost to implement (~200 LOC).

### 11.5 Regional deployment abstraction (now, even unused)

Add fields now to avoid painful refactor later:

- `Organization.region: str(8)`         — `"in"`, `"eu"`, `"us"`, `"sg"`, etc.
- `Agent.region: str(8)`                — derived from license, set at enrollment
- `Plan.allowed_regions: list[str]`     — JSONB array, e.g. enterprise plan unlocks "in" + "eu"
- `Settings.detection_region`           — env, identifies which region this control plane belongs to

In Sprint 0–4 this is single-region (`in` only). Multi-region rollout = future sprint, but tables already carry the column → no destructive migration.

### 11.6 WebSocket handler discipline

WS handlers (`backend/app/websocket/*`) **must not** mutate DB directly. They publish to a service:

- `ws/agent_control.py` receives heartbeat → calls `agents_service.record_heartbeat(...)` (which writes DB).
- `ws/dashboard.py` only reads + broadcasts.
- New CI rule: AST check rejects `Session.add(`/`session.commit(` inside any file under `backend/app/websocket/`.

### 11.7 Edge-node provider interface (future-proof scoring)

`backend/detection_engine/providers.py` (NEW):

```python
class DetectionProvider(Protocol):
    async def score_command(self, req: VerdictRequest, ctx: ScoringContext) -> VerdictResponse: ...

class CloudEngineProvider:    # default — calls backend/detection_engine/pipeline directly
class RegionalEngineProvider: # forwards to closest regional pop via gRPC (future)
class LocalEngineProvider:    # for air-gapped on-prem — runs cython-compiled engine in-process
```

`detection_service.score_command` (`backend/app/services/detection_service.py:25`) becomes a thin dispatcher:
```python
provider = get_provider(org.region, settings.detection_region)
return await provider.score_command(req, ctx)
```

Adding a new region = one new provider, no other code touched.

### 11.8 CI / quality gates

`.github/workflows/quality.yml` (NEW) — every PR must pass:

| Gate | Tool | Failure mode |
|---|---|---|
| `iaac_agent/` does not import `detection_engine`, `app`, `core`, `billing`, `org_scope` | custom AST walker (`scripts/check_boundaries.py`) | Hard fail |
| No secrets in agent bundle | `gitleaks` + grep for `sk_live_`, `paddle_live_`, RSA private | Hard fail |
| No blocking sync I/O in async hot paths | `flake8-async` + custom check on `backend/app/api/routes/events.py` (no `time.sleep`, no `requests.*`, no `psycopg2`) | Hard fail |
| Type annotations | `mypy --strict` on `backend/agent_transport/`, `backend/detection_engine/providers.py`, `backend/billing/`, `backend/org_scope/` | Hard fail |
| Format | `ruff format --check`, `ruff check` | Hard fail |
| Tests | `pytest backend/tests/ -q` (existing 145-case audit corpus) | Hard fail at <100% strict categories or <95% overall |
| BPF build | `clang` compile + `bpftool prog show` smoke | Hard fail |

### 11.9 Chaos / fault injection tests

`backend/tests/chaos/` (NEW) — runs nightly, not on every PR:

- `test_kill_agent_during_execve.py` — start a long-running execve, SIGKILL agent userspace, assert kernel hook enters `agent_dead_fallback` within 1.5s
- `test_drop_websocket_mid_request.py` — sever WS during a verdict — agent times out cleanly, falls back to cache, queues event for replay
- `test_corrupt_cache.py` — manually flip a bit in the LRU cache; agent detects checksum mismatch (signed cache entries), refetches from cloud
- `test_redis_unavailable.py` — Redis down → license cache invalidated, falls back to per-request DB lookup with rate cap
- `test_paddle_webhook_delayed.py` — webhook arrives 30 min late, after nightly reconcile already ran — dedup table prevents double-apply
- `test_db_failover.py` — primary Postgres shutdown during ingest — connection-pool retry against replica, no data loss past 5s window

### 11.10 Forensic snapshot (plan-gated)

For every BLOCK event, optionally capture richer forensic context. Feature-gated by `Plan.features.forensic_snapshots` (BFSI/Enterprise only):

```python
class ForensicSnapshot(Base):
    event_id: UUID PK FK events.id
    cwd: str
    env_allowlisted: dict           # only env vars from a server-defined safelist
    parent_tree: list[ProcessNode]  # walk from this PID up to PID 1 — pid, ppid, comm, exe, sha256
    tty: str
    binary_sha256: str | None       # of the would-be-execve'd binary
    captured_at: datetime
```

Captured by agent in BPF userspace handler at the moment of denial. Sent in a separate POST `/api/events/{id}/forensic` after the sync verdict returns (does not block the verdict). Compliance regions (e.g. EU, India DPDP) may require redaction — handled by `org_scope.forensic_redactor`.

### 11.11 Decouple LSM and seccomp implementations

`iaac_agent/kernel_runtime/lsm.py` and `iaac_agent/kernel_runtime/seccomp.py` are **independent** modules. No shared base class. No fallback inheritance. The agent's bootstrap chooses one or the other at install time based on kernel-feature probe — **never** loads both for the same agent. Fallback logic kept in a thin `kernel_runtime/__init__.py:select_backend()` factory function (≤30 LOC) that does a one-shot probe and freezes the choice.

This avoids: a kernel update silently switching backend mid-flight; tightly-coupled bug surface; LSM regressions cascading into seccomp.

### 11.12 Frontend aesthetic (already shipped — codify)

Frontend redesign already landed (white-first enterprise tokens — see prior commits). Codify into procurement-review checklist:

- White / graphite backgrounds (`canvas`, `surface`, `surface-muted`)
- Restrained red — only for `critical`, `blocked`, `revoked` states
- Emerald — only for `healthy`, `allowed`, `resolved` states
- Dense operational data tables (≤14 px line-height in compact mode)
- Reference aesthetics: CrowdStrike Falcon, Datadog Security, Palo Alto Cortex XDR. **NOT** cyberpunk hacker UI.
- Every data-display component must have a screenshot in `frontend-next/docs/aesthetic.md` so design reviews can spot drift.

---

## 12. Sprint sequencing — kernel-first explicit ordering

Order is non-negotiable:

| # | Sprint | Output | Gate to next |
|---|---|---|---|
| 0 | Kernel hooks + sync verdict + cache + replay queue (§3.5) | Unbypassable agent on test VM, p99 < 100 ms cold, < 5 ms warm | Chaos test suite green |
| 1 | Multi-tenant foundation + audit-chain + regional fields (§5.1, 11.4, 11.5) | `org_id` everywhere, hash-chained audit | All existing routes are org-scoped |
| 2 | Verdict protocol package + replay-attack defenses + provider interface (§11.2, 11.3, 11.7) | Single `verdict_protocol.v1` module shared agent + cloud | mypy strict pass |
| 3 | Paddle billing + licenses + quotas (§4.4, 5.3-5.5) | Customer signs up, pays, gets install URL | Webhook chaos test green |
| 4 | Installer pipeline + license-bound agent + forensic snapshots (§3.3, 5.4, 11.10) | curl|bash → unbypassable agent on customer VM | Procurement-review checklist passes |

**Frontend / billing UI / marketing pages**: parallel-track AFTER Sprint 2 hardens. Never gate Sprint 0–2 on UI work.

---

## 13. DevOps execution process — phase-by-phase runbook

Operational complement to §6. §6 = engineering deliverables per sprint. §13 = what DevOps owns to ship them safely. Sized for 1–3-person platform team supporting India-domiciled SaaS founder selling internationally + air-gap.

### Phase 0 — Prereqs (week 0, before Sprint 0)

| Item | Owner | Done when |
|---|---|---|
| GitHub org + private repo policies (branch protection, required reviews on `main`) | DevOps | `main` protected; PRs require 1 approval + green CI |
| DNS: `iaac.cloud`, `api.iaac.cloud`, `app.iaac.cloud` + per-region `in-`, `eu-`, `us-` prefixes | DevOps | A/CNAME records resolve from public DNS |
| Cloud accounts: AWS + GCP (multi-cloud for region resilience), separate `staging` + `prod` orgs | DevOps | IAM org structure approved; root MFA enabled |
| Container registry: ghcr.io for OSS deps + private artifact server (S3 + CloudFront with Lambda@Edge auth) for proprietary images | DevOps | Images pushable + pullable with PAT |
| Secret manager: Vault on staging, AWS Secrets Manager mirror in prod | DevOps | All secrets declared; rotation policies defined |
| **RSA keypair ceremony** for license signing — air-gap laptop, generate 4096-bit key, store priv-key in YubiKey/HSM, distribute pub-key to deploy artifacts | Founder + DevOps | Priv-key inaccessible to any single individual; pub-key fingerprint recorded in `etc/server-pubkey.fpr` |
| Paddle sandbox + Indian seller onboarding (PAN + GSTIN) | Founder | Sandbox webhooks land at staging URL |
| Sentry / Datadog account | DevOps | Backend reports errors; alerting rules created |

### Phase 1 — CI/CD bootstrap (week 1, runs alongside Sprint 0)

`.github/workflows/` (NEW):

| Workflow | Trigger | What it does |
|---|---|---|
| `quality.yml` | every PR | §11.8 gates: boundary check, mypy --strict, ruff, pytest, BPF compile smoke. Hard fail = no merge. |
| `build-agent.yml` | tag `agent-v*` + nightly main | Compile BPF (clang 14, kernel headers 5.15+), Rust loader (cross-musl), PyInstaller daemon. Output signed `.deb` + `.rpm` + tarball. Push to artifact server. |
| `build-images.yml` | tag `release-v*` + on `main` push | Multi-arch backend + frontend Docker images. Cosign-signed, SBOM attached. |
| `release.yml` | tag `release-v*` | Compose air-gap bundle, GPG-sign, upload to private S3 with per-customer presigned URLs. |
| `chaos.yml` | nightly cron | §11.9 chaos suite against ephemeral staging. Failure pages on-call. |

CI gates NON-NEGOTIABLE — see §11.8. No skip-CI merges to `main`. Hotfix path: tag `hotfix-v*` bypasses chaos suite only; chaos must run within 24h post-deploy; revert immediately on failure.

### Phase 2 — Infra-as-code (week 2)

`infra/terraform/` (NEW):

```
infra/terraform/
├── modules/
│   ├── control-plane-vm/        # single-VM customer footprint
│   ├── control-plane-k8s/       # multi-node Helm-based footprint
│   ├── postgres/                # RDS or self-host on EBS
│   ├── redis/                   # ElastiCache or self-host
│   └── monitoring/              # Prometheus + Grafana + Alertmanager
├── environments/
│   ├── staging-in/              # ap-south-1 staging
│   ├── prod-in/                 # ap-south-1 prod
│   └── customer-template/       # rendered per-tenant for managed deploys
└── airgap/                      # docker-compose.yml + offline-install.sh templates
```

Sizing baseline (per "Multi-server within one organization"):
- 1–500 endpoints: 4 vCPU / 8 GB / 100 GB SSD
- 500–5000: 8 vCPU / 32 GB / 1 TB SSD
- 5000+: small k8s cluster (3 nodes), HPA enabled

Helm chart `helm/iaac/` (NEW). `values.yaml` exposes: `airgap=true|false`, `region=in|eu|us|sg`, `paddleEnv=sandbox|production`, `imageRegistry`. Per-tenant override files generated by `scripts/render-helm-values.py`.

### Phase 3 — Migration runbook

Alembic order (Sprint 1–4 sequenced):

1. `004_multi_tenant.py` (Sprint 1) — Organization + Plan tables, default-org backfill, org_id FKs, audit-chain columns
2. `005_billing.py` (Sprint 2) — Subscription, License, UsageDaily, PaymentEvent
3. `006_p1_p2_p4_tables.py` (already shipped) — review-policy + custom-rules tables
4. `007_forensic.py` (Sprint 4) — ForensicSnapshot, plan-gated

Pre-migration checklist (every migration, no exception):

```
[ ] DB pg_dump backup with timestamp written to encrypted S3
[ ] Migration tested on staging-clone built from prod backup ≤24h old
[ ] Maintenance window announced 7 days ahead (in-app banner + email)
[ ] Rollback plan: `alembic downgrade -1` tested against the backup
[ ] DBA approval recorded in #iaac-deploys
```

Already learned (commit 4869530 "mvp working"): `Base.metadata.create_all` raced alembic, caused DuplicateTableError on 006. **Permanent rule**: alembic is the only schema authority. `IAAC_DEV_CREATE_ALL=1` is dev-only — never set in staging or prod.

### Phase 4 — Secrets management

| Secret | Storage | Rotation | Notes |
|---|---|---|---|
| Paddle API key | Vault `secret/paddle/api_key` | annual | Mounted as env on backend pods |
| Paddle webhook secret | Vault `secret/paddle/webhook_secret` | rotate on suspected leak | HMAC verification per §4.4 |
| License RSA priv key | Vault `secret/license/private_key` (KV v2, sealed) | every 2 years | Also stored on offline YubiKey for break-glass |
| License RSA pub key | bundled in installer (public, safe) | published with each agent release | Fingerprint pinned in agent code |
| DB password | Vault dynamic creds (PostgreSQL secret engine), 24h TTL | continuous | Backend uses Vault agent sidecar |
| Redis password | Vault static, ACL-scoped | quarterly | |
| Backend JWT signing secret (HS256 — separate from license RS256) | Vault `secret/auth/jwt` | quarterly with dual-key cutover | `app/core/security.py:142` already supports KID-based rotation |
| Per-tenant install token | DB `Organization.bootstrap_token`, ephemeral | single-use | Invalidated on first enroll |
| GPG package signing key | YubiKey (ed25519) | every 5 years | apt + rpm signing only — separate from license RSA |

**Break-glass**: founder has paper-printed Vault root token in fireproof safe. Recovery procedure documented in `runbooks/vault-recovery.md`.

### Phase 5 — Agent build pipeline (CI)

Triggered by tag `agent-v*`. Stages:

```
[ stage: bpf-compile ]
  - container: builder/bpf:llvm14-kheaders5.15
  - script: make -C iaac_agent/bpf/
  - artifacts: execve_lsm.bpf.o, execve_tp.bpf.o, seccomp_filter.bpf

[ stage: rust-loader ]
  - container: rust:1.78-musl
  - script: cargo build --release --target x86_64-unknown-linux-musl (also aarch64)
  - artifacts: target/x86_64-unknown-linux-musl/release/iaac-loader

[ stage: python-bundle ]
  - container: python:3.12-slim
  - script: pyinstaller packaging/iaac-agent.spec
  - artifacts: dist/iaac-agent

[ stage: assemble ]
  - script: scripts/assemble-agent-tree.sh dist/  (lays out /opt/iaac-agent/)

[ stage: package ]
  - parallel:
    - dpkg-deb --build → iaac-agent_<ver>_amd64.deb
    - rpmbuild         → iaac-agent-<ver>.x86_64.rpm
    - tar czf          → iaac-agent-<ver>-linux-amd64.tgz
  - sign: gpg --detach-sign --armor for each artifact
  - SBOM: syft → spdx-json attached

[ stage: publish ]
  - upload to apt repo (Release + InRelease + Packages.gz)
  - upload to rpm repo (createrepo + repodata signing)
  - upload tarball + .sig to artifact server
  - cosign sign all
```

### Phase 6 — Air-gap bundle pipeline (CI)

Triggered by tag `release-v*`. Output is one `iaac-airgap-<ver>.tgz` + detached `.sig` (~3 GB).

```
[ stage: build-images ]    → docker save iaac-backend:<ver> + iaac-frontend:<ver> + postgres:15 + redis:7 + ollama:0.x
[ stage: pull-models ]     → ollama pull qwen2.5-coder:1.5b → tar ~/.ollama/models
[ stage: bundle-agent ]    → include amd64 + arm64 .deb + .rpm + tarballs from Phase 5
[ stage: render-templates ]→ docker-compose.yml.tpl + airgap-install.sh.tpl with per-customer placeholders
[ stage: license-stub ]    → license.jwt.tpl (signed per-customer downstream by ops, NOT in CI)
[ stage: pack ]            → tar | gzip → iaac-airgap-<ver>.tgz
[ stage: sign ]            → gpg --detach-sign + sha256sum
[ stage: upload ]          → S3 bucket s3://iaac-airgap-prod/<ver>/, presigned URLs gated by Paddle subscription
```

### Phase 7 — Day-2 operations

**Monitoring** (Prometheus + Grafana, pre-built dashboards):

| Dashboard | Key panels | Alert thresholds |
|---|---|---|
| Ingest health | events QPS, p50/p95/p99 verdict latency, cache hit rate, queue depth | p99 > 150ms (5min) → page; cache hit rate < 80% (15min) → warn |
| Agent fleet | online count, offline count, drift %, agents past expiry warning | fleet drop > 10% in 5min → page; > 5% agents licence-expired → warn |
| Billing pipeline | Paddle webhook lag, dedup hits, reconcile diffs | webhook fail count > 0 (1h) → page; reconcile diff > 0 → warn |
| DB | pg_stat_activity, replication lag, slow queries | lag > 30s → page; long-running queries > 60s → warn |
| LLM (Ollama) | tokens/sec, queue depth, GPU util (if applicable) | queue > 100 (5min) → warn |

**Logging**: structured JSON via structlog (already in `core/logger.py`). Ship to customer's SIEM via syslog or Vector sidecar — never to IAAC's central log infra for air-gap tenants.

**Backup** (Postgres-only — Redis is cache, no backup):
- Hourly WAL archive to encrypted S3 (or customer-controlled object store for air-gap)
- Nightly base backup
- Quarterly restore drill on `staging-restore` env — must complete < 30min RTO
- Retention: 90 days hot, 7 years cold (BFSI compliance)

**Update propagation**:
- Quarterly cadence (Mar/Jun/Sep/Dec) for non-critical
- Hot-fix path: any-time signed bundle drop
- Customer flow: download bundle → verify GPG sig → run `iaac-update.sh` → backend rolling restart → frontend rolling restart → agents self-update opt-in via heartbeat
- Rollback: previous version always retained on disk, `iaac-rollback.sh` reverses

### Phase 8 — Customer onboarding runbook

```
1. [ Sales ]    Hands off signed contract + Paddle invoice ID + plan tier + region + air-gap?yes/no
2. [ Founder ]  Approve license issuance in admin panel (super_admin route)
3. [ DevOps ]   Run scripts/provision_tenant.py:
                  --org "Bank Of X"
                  --plan bfsi
                  --region in
                  --airgap true
                  --validity-days 365
                Outputs:
                  - license.jwt (RSA-signed)
                  - install_token (single-use, 24h)
                  - airgap_bundle_url (presigned S3, 7-day expiry)
                  - admin_user (auto-generated, password emailed via secure channel)
4. [ DevOps ]   Encrypted hand-off to customer's IT lead via Signal/Keybase
5. [ Customer ] Downloads bundle, verifies GPG, runs install.sh
6. [ Customer ] Logs in at https://iaac.<their-domain>.lan, rotates super-admin password
7. [ Customer ] Adds first endpoint via Add-Agent wizard (verifies wire end-to-end)
8. [ DevOps ]   SLA clock starts; on-call rotation includes this tenant
9. [ Founder ]  Quarterly check-in: usage report + upgrade conversation
```

### Phase 9 — Regulatory & compliance docs (parallel track)

| Doc | Owner | Target | Why |
|---|---|---|---|
| SOC 2 Type I | Founder + auditor | Year 1 | Every BFSI buyer asks |
| SOC 2 Type II | Founder + auditor | Year 2 | Mandatory for >$1M ACV deals |
| ISO 27001 readiness | DevOps | Year 1 H2 | EU buyers expect |
| HIPAA BAA template | Lawyer | Pre-first-Healthcare-deal | Required to ship to Healthcare tenant |
| DPDP Act 2023 disclosure | Founder | Pre-first-Indian-deal | India regulatory mandate |
| DPA template (per-customer) | Lawyer | Pre-first-EU-deal | Downstream of Paddle DPA |
| Annual pen-test report | 3rd-party | Year 1 + every 12 months | Procurement gate |

### Process gates — release criteria

No release to prod without ALL of:
- [ ] All §11.8 CI gates green
- [ ] §11.9 chaos suite green (last 7 days)
- [ ] Migration tested on staging clone built from prod ≤24h
- [ ] Release notes signed off by founder
- [ ] Customer-facing CHANGELOG updated
- [ ] Rollback plan reviewed and dry-run on staging
- [ ] Monitoring dashboards confirm green baseline (no fires in 24h)

Hotfix exception: chaos suite skip allowed IF P0 customer incident; chaos must run within 24h post-deploy; revert immediately on failure.

### On-call rotation (post-Sprint 4)

- 1-week shifts; founder + 1 devops as primary; Sprint 4+ adds a 2nd devops as secondary
- PagerDuty (or Opsgenie) integrations: monitoring alerts → on-call → 15-min ack SLA
- Runbooks in `runbooks/` (markdown), one per alert type, version-controlled
- Post-incident review template in `runbooks/POSTMORTEM_TEMPLATE.md`; blameless format
