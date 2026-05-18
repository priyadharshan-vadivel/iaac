# IAAC — DevOps Deployment Requirements

> Practical inventory of every third-party service, API, domain, and subscription IAAC needs to deploy. For each item: what it's for, is it required or optional, paid vs free tier, recommended provider, the env var or config key it lives behind.
>
> Goal: ship a working production deployment of IAAC at **near-zero monthly cost** for the pilot stage. Upgrade only when revenue justifies it.

---

## TL;DR — can we deploy fully free?

**Yes, for a pilot deployment.** The only unavoidable paid cost is the **domain name (~$8–12/year)**. Everything else has a usable free tier:

| Need | Free path | When to upgrade |
|---|---|---|
| Domain | $8–12 / year (Namecheap, Cloudflare Registrar) | Never, unless you outgrow your TLD |
| TLS cert | Let's Encrypt (free, auto-renew) | Never |
| DNS | Cloudflare DNS (free) | Never for DNS itself |
| VPS / compute | Oracle Cloud Always Free (4 ARM vCPU, 24 GB RAM, 200 GB disk — permanent) | When you need >24 GB RAM or multi-region |
| PostgreSQL | Supabase free (500 MB) / Neon free (3 GB) / self-host on the VPS | When DB > 3 GB or you need point-in-time recovery |
| Redis | Upstash free (10k commands/day) / self-host on the VPS | When you cross 10k commands/day |
| Email (forgot password, verify email, MFA, alerts) | Resend free (100/day, 3,000/month) | Cross 3k/month |
| LLM (Tier-1 + Tier-2 classification) | Ollama self-hosted on VPS (qwen2.5-coder 1.5B + 3B), OR Groq free tier, OR Google Gemini free tier | Cross free quotas |
| SSO (Google login) | Google OAuth (free for app, $0) | Never |
| Monitoring / errors | Sentry free (5k events/month) + UptimeRobot free (50 monitors) | Never for early stage |
| Object storage (audit log archive, agent artefacts) | Cloudflare R2 free (10 GB) / Backblaze B2 free (10 GB) | Cross 10 GB |
| Payments (when we go SaaS) | Paddle (no platform fee, pay per transaction only, MoR) | Always pay-as-you-earn |

**Total monthly cost for a free-tier pilot deployment: ~$1/month** (just the prorated domain). Once you bring up Oracle Cloud Always Free and you have a domain, IAAC runs.

---

## 0. Status check — `aegisz.in` (verified live)

Live DNS / WHOIS / HTTPS inspection performed against `aegisz.in` on 2026-05-13. Verdict: **domain is healthy, owned, and ready to use for IAAC.** A few DNS additions are needed before you can send transactional email through Resend (forgot-password, verify-email, etc.) — none are blockers, all are free.

### What we found

| Check | Result | Verdict |
|---|---|---|
| Registrar | **HOSTINGER operations, UAB** | Fine. Can stay there or transfer to Cloudflare Registrar later for $0 markup. |
| Registry expiry | **2027-05-08** | ~1 year of runway. Set up auto-renew at Hostinger. |
| Registrant | **Aegisz, Tamil Nadu, IN** | Confirmed Indian-domiciled — matches the Paddle MoR onboarding story. |
| Domain status | `clientTransferProhibited` (good — registrar lock against hijack) | Healthy. |
| Nameservers | `ns1.vercel-dns.com`, `ns2.vercel-dns.com` | Currently on Vercel DNS (the marketing site lives on Vercel). |
| A records | `64.29.17.1`, `64.29.17.65` | Vercel anycast. |
| `www.aegisz.in` | Returns HTTPS 200, Vercel-served | Marketing site running. |
| `aegisz.in` apex | 307 redirect → `www.aegisz.in` | Working. HSTS enabled (`max-age=63072000`). TLS valid. |
| MX records | `mx1.improvmx.com`, `mx2.improvmx.com` | **ImprovMX free email forwarding is already configured.** Inbound `contact@aegisz.in` mail forwards to a real mailbox (likely a Gmail). |
| SPF | `v=spf1 include:spf.improvmx.com ~all` | Currently authorizes ImprovMX only. **Will need to be extended to include Resend before transactional mail works.** |
| DKIM | No common selectors found (no Resend / Google / default selectors) | **Needs to be added when you verify the domain in Resend.** |
| DMARC | **Missing** — no `_dmarc.aegisz.in` TXT record | **Needs to be added.** Without DMARC, password-reset emails will fail strict-policy mail servers. |

### Can we use `aegisz.in` for IAAC? — **Yes.**

Two practical options:

**Option A — use a subdomain (recommended).** Keep the marketing site on `aegisz.in` / `www.aegisz.in` exactly as it is on Vercel. Add a new subdomain like `app.aegisz.in` or `iaac.aegisz.in` for the IAAC backend + dashboard. Zero risk to the existing marketing site, zero Vercel changes needed.

**Option B — move DNS to Cloudflare entirely.** Migrate nameservers from Vercel DNS to Cloudflare DNS (free). Lets you keep the marketing site on Vercel (Vercel works fine with Cloudflare-managed DNS) AND gives you the Cloudflare WAF / DDoS / R2 perks. More work day-0. Reserve for later.

**Recommended for IAAC launch:** Option A. The Vercel DNS console lets you add new subdomain records in <60 seconds — no migration needed.

### What to add to DNS (in Vercel's DNS dashboard)

```dns
# Backend + dashboard subdomain — point to Oracle Cloud VPS public IP
A     iaac        <ORACLE_CLOUD_PUBLIC_IPV4>
# (optional IPv6)
AAAA  iaac        <ORACLE_CLOUD_PUBLIC_IPV6>

# Extend SPF to authorize Resend AND keep ImprovMX
# REPLACE the existing TXT @ "v=spf1 include:spf.improvmx.com ~all" with:
TXT   @           "v=spf1 include:spf.improvmx.com include:_spf.resend.com ~all"

# DKIM — Resend gives you this exact value after you verify the domain in their dashboard
TXT   resend._domainkey   "<value from Resend verification screen>"

# DMARC — add new (does not exist yet)
TXT   _dmarc      "v=DMARC1; p=quarantine; rua=mailto:dmarc@aegisz.in; pct=100; adkim=s; aspf=s"
```

### Existing health is already good — don't break these

- Vercel nameservers stay (marketing site continues to work).
- `www.aegisz.in` continues to serve the marketing site from Vercel.
- The existing ImprovMX MX records stay. Mail to `contact@aegisz.in`, `support@aegisz.in`, etc. continues to forward to the underlying mailbox.

### Auto-renew reminder

Hostinger by default auto-renews `.in` domains for ~₹600–800/year (~$7–10/year). Confirm auto-renew is **on** in your Hostinger billing console. A lapsed domain would brick every running agent's verdict path and every customer's dashboard.

---

## 1. Domain name (REQUIRED, paid, ~$8–12/year)

### Why you need one

- **HTTPS / TLS** — Let's Encrypt only issues certs to a real domain. You cannot run TLS on a raw IP.
- **Agent install one-liner** — `curl -fsSL https://iaac.example.com/install.sh | sudo bash`. Customers will not paste a raw IP into a sudo command.
- **Dashboard URL** — SOC analysts open the dashboard from a browser. Memorable URL matters for sales calls.
- **Email deliverability** — SPF / DKIM / DMARC records must live on a domain you own. Without these, password-reset and verification emails land in spam.
- **JWT issuer claim** — `iss` claim on tokens should be a stable URL.

### Recommendations

| Registrar | Cost / year | Notes |
|---|---|---|
| **Cloudflare Registrar** | At cost (~$8–9 for `.com`) | No markup. Cheapest. Comes with free DNS + DDoS + WAF on the same dashboard. **Recommended.** |
| Namecheap | $9–12 first year | Familiar UI, frequent first-year promos |
| Porkbun | $9–10 | Good support, free WHOIS privacy |

### What to set up

1. Buy `aegisz.app` or `iaac.aegisz.in` (subdomain of an existing AEGISZ domain is free).
2. Point name servers to Cloudflare.
3. Add A record: `iaac` → VPS public IP.
4. Add CNAME: `app` → `iaac.aegisz.in` (or use a separate subdomain).
5. Add MX / TXT records once you pick an email provider (§5).

### Free shortcut (NOT recommended for production)

- **DuckDNS, FreeDNS, No-IP** — free subdomain, dynamic DNS. Fine for a private demo. Will fail enterprise procurement and look unprofessional in customer-facing URLs.

### Env vars touched

```bash
PUBLIC_URL=https://iaac.aegisz.in
FRONTEND_BASE_URL=https://iaac.aegisz.in
GOOGLE_REDIRECT_URI=https://iaac.aegisz.in/api/auth/sso/google/callback
```

---

## 2. TLS / HTTPS certificate (REQUIRED, FREE)

### Provider

**Let's Encrypt** via `certbot` and Nginx. Already wired in `README.md` deployment block:

```bash
sudo certbot --nginx -d iaac.aegisz.in
```

Auto-renews every 60 days via the systemd timer that certbot installs. Zero ongoing work.

### Alternative

**Cloudflare Origin Certificate** (15-year, free) — if you put Cloudflare in front of your VPS. Saves you the certbot step but requires Cloudflare proxying.

---

## 3. DNS (REQUIRED, FREE)

### Provider

**Cloudflare DNS** (free, unlimited records, anycast, global, fast). Bonus: free DDoS protection, free WAF, free analytics, free Page Rules.

### Records you need

| Type | Name | Value | Purpose |
|---|---|---|---|
| A | `iaac` | VPS public IPv4 | Backend + dashboard |
| AAAA | `iaac` | VPS public IPv6 (if available) | IPv6 reachability |
| CNAME | `www` | `iaac.aegisz.in` | Vanity |
| MX | `@` | Email provider's MX (e.g. Resend doesn't need MX for outbound; for inbound use ImprovMX free forwarding) | Inbound email |
| TXT | `@` | `v=spf1 include:_spf.resend.com ~all` | SPF |
| TXT | `resend._domainkey` | (DKIM value from Resend dashboard) | DKIM |
| TXT | `_dmarc` | `v=DMARC1; p=quarantine; rua=mailto:dmarc@aegisz.in` | DMARC |

---

## 4. Compute / VPS (REQUIRED, FREE TIER AVAILABLE)

### Recommendations ranked by free-ness

| Provider | Free tier | Spec | Catch |
|---|---|---|---|
| **Oracle Cloud — Always Free** | Permanent | 4 ARM vCPU (Ampere A1), **24 GB RAM**, 200 GB block storage | Capacity-constrained in popular regions; persistence requires a credit card on file. ARM-only, so Docker images must be multi-arch (Postgres, FastAPI, Next.js all are). **Best free tier on the market for IAAC's profile.** |
| **AWS Free Tier** | 12 months | t2.micro (1 vCPU, 1 GB RAM) | Expires. 1 GB RAM is too small to run Postgres + backend + frontend together. |
| **GCP $300 credit** | 90 days | Any spec | Burns credit. Good for a 3-month pilot, not for steady-state. |
| **Hetzner Cloud** | None — but cheapest paid | CX22: 2 vCPU, 4 GB RAM, **€4.51/month** | If Oracle is unavailable in your region, Hetzner is the lowest-cost paid alternative. |
| **DigitalOcean / Vultr / Linode** | None — but $5–6/month entry boxes | 1 vCPU, 1 GB — too small | Skip for IAAC. |

### Recommended path

1. **Pilot stage:** Oracle Cloud Always Free, 4 ARM vCPU / 24 GB RAM in Mumbai or Frankfurt region.
2. **First paid customer:** keep Oracle until you hit a capacity limit. Add a Hetzner box (€4.51/month) for redundancy.
3. **>20 paid customers:** move to a managed Kubernetes (DigitalOcean DOKS or Hetzner k3s) and start sharding by region.

### What runs on the VPS

- Nginx (reverse proxy + TLS termination)
- FastAPI backend (Docker)
- Next.js frontend (Docker)
- PostgreSQL 17 (Docker, with persistent volume)
- Redis (Docker, optional — Upstash free tier is an alternative)
- Optional: Ollama with `qwen2.5-coder:1.5b` + `qwen2.5-coder:3b` (~3 GB RAM total)
- `certbot` (host package, not Docker)

The full stack runs comfortably inside 4 vCPU / 8 GB RAM. The 24 GB Oracle box has substantial headroom for Ollama + caching.

---

## 5. Email / transactional mail (REQUIRED, FREE TIER)

### What email IAAC needs to send (from grep of the codebase)

The backend has a full email pipeline (`backend/app/services/email_service.py`, `notification_service.py`, templates folder). Concrete flows that send mail:

- **Email verification on signup** (`/api/auth/register` issues `email_verification_token`, dispatches verify-email link via `_dispatch_verification_email`).
- **Forgot password / password reset** (`/api/auth/forgot-password` route exists — `forgot_password.py`).
- **Invitations** (org admin invites a user; Invitations subsystem confirmed in the knowledge graph).
- **MFA enrolment confirmation + recovery codes**.
- **Alert notifications** (CRITICAL alerts can be configured to email the org's notification address; `notification_service.py` has `deliveremail`).
- **Super-admin actions** (account-disabled, license-revoked, plan changes).

### Provider recommendations

| Provider | Free tier | Pros | Cons |
|---|---|---|---|
| **Resend** | 100 emails/day, **3,000/month** | Default in `config.py` (`email_provider: "resend"`). Best-in-class DX. DKIM auto-setup. React Email template support. | Limited to 3k/month free. |
| **Brevo (Sendinblue)** | 300/day = ~9,000/month | Higher daily cap | Older UI, slower DX |
| **MailerSend** | 3,000/month | Decent DX | Same cap as Resend |
| **Amazon SES** | 62,000/month free if you send from EC2 | Cheapest at scale ($0.10 per 1,000) | Sandboxed by default — must request production access; slower setup |
| **Self-hosted SMTP (Postfix)** | Truly free | No quota | Deliverability is a permanent fight. **Do not do this for production.** Spam folder is the default outcome without dedicated IP warming. |

### Recommended path

- **Pilot:** **Resend free tier**. 3,000 emails/month covers ~30 active orgs at typical transactional volume.
- **First paid customer:** stay on Resend free until you exceed 3k/month. Then $20/month for 50k.
- **>10 paid customers:** move to Amazon SES if cost matters, stay on Resend if DX matters.

### What to set up

1. Sign up at `resend.com` (free, no credit card).
2. Add domain `aegisz.in`.
3. Copy the three DNS records Resend gives you (SPF / DKIM / return-path) into Cloudflare.
4. Wait for verification (typically <10 min).
5. Get an API key.

### Env vars touched

```bash
EMAIL_ENABLED=true
EMAIL_PROVIDER=resend
EMAIL_FROM="IAAC Security <contact@aegisz.in>"
RESEND_API_KEY=re_xxxxxxxxxxxx
EMAIL_COOLDOWN_SECONDS=120
EMAIL_MAX_ATTEMPTS=3
```

### Inbound email (optional, for `contact@`, `support@`)

- **ImprovMX** (free, unlimited forwards) — forwards `contact@aegisz.in` to your real Gmail. No mailbox to manage. **Already configured on `aegisz.in`** (`mx1.improvmx.com`, `mx2.improvmx.com` confirmed in DNS).
- **Cloudflare Email Routing** (free) — same idea, integrated with Cloudflare DNS.

---

## 5a. Mailbox strategy — do you need a real `contact@aegisz.in` inbox?

Short answer: **no real mailbox is required.** The setup IAAC needs is split into two halves; the inbound half is already solved on `aegisz.in`.

### Two halves of email — keep them straight

| Concern | What it does | What `aegisz.in` needs |
|---|---|---|
| **Outbound (transactional)** — send forgot-password, verify-email, MFA, invitations, alert notifications | Backend pushes through a relay (Resend by default) | A *sender address* (e.g. `noreply@aegisz.in`) and DNS records — **NO mailbox needed.** Nothing ever lands in a real inbox for `noreply@`. |
| **Inbound (humans replying)** — someone hits "reply" to a password-reset email, a customer emails `contact@aegisz.in`, an auditor emails `dpo@aegisz.in` | Mail server receives + delivers somewhere a human can read it | A way for `*@aegisz.in` to reach a human. **Already solved on `aegisz.in` via ImprovMX free forwarding.** |

You only need a "real mailbox" if you want **multi-user team inboxes with reply-from-the-domain** (e.g. support agent A replies to a ticket and the reply shows up as coming from `support@aegisz.in`, not from their personal Gmail). That's a Google Workspace / Microsoft 365 use case — not required for IAAC's launch.

### Recommended addresses to set up

Configure these as **ImprovMX forwarding aliases** (free, all forward to one real mailbox you already own — e.g. your founder Gmail). Two minutes of work in the ImprovMX dashboard.

| Address | Purpose | Used by |
|---|---|---|
| `noreply@aegisz.in` | "From" address on outbound transactional email | Backend (`EMAIL_FROM` env var). Replies to this go to ImprovMX → bounce / forward to a monitored inbox. |
| `contact@aegisz.in` | Public-facing inbox for prospect inquiries, the website CTA | Already shown on `aegisz.in` website. Forward to founder Gmail. |
| `support@aegisz.in` | Customer support inbox once you have paying customers | Forward to founder Gmail until volume justifies a real helpdesk (Plain, HelpScout, etc.). |
| `security@aegisz.in` | Vulnerability disclosure / security reports — non-negotiable for SOC 2 and enterprise procurement | Forward to founder Gmail. Add a `security.txt` file at `https://aegisz.in/.well-known/security.txt` referencing it. |
| `dpo@aegisz.in` | Data protection officer — needed for GDPR / DPDP compliance once you take EU or Indian PII | Forward to founder Gmail. |
| `dmarc@aegisz.in` | Aggregate DMARC report ingest (the address in the DMARC `rua=` tag) | Forward to founder Gmail OR to a service like Postmark DMARC monitoring (free). |
| `billing@aegisz.in` | Paddle invoice copies, subscription notifications | Forward to founder Gmail. |
| `abuse@aegisz.in` | Required by RFC 2142; spam complaints, abuse reports | Forward to founder Gmail. |

### Setup (3 minutes, all free)

1. Log into ImprovMX (`https://improvmx.com/` — sign in with the Google account ImprovMX is already linked to for `aegisz.in`).
2. Confirm `aegisz.in` is verified (MX records already exist in DNS — should already be green).
3. Add the 8 aliases above, each pointing to your single real mailbox.
4. **Important — set up an SMTP relay credential for `noreply@aegisz.in`:** ImprovMX free tier is forward-only. **You don't actually send from ImprovMX** — Resend sends on your behalf. ImprovMX only handles the inbound "reply" leg.

### When you'd need a real mailbox (paid)

- You hire a support engineer and want them to **reply** from `support@aegisz.in` instead of their personal address.
- Compliance auditor demands shared-mailbox audit trails (rare; only enterprise SOC 2 Type II at scale).

Then upgrade to:

| Provider | Cost | Notes |
|---|---|---|
| **Google Workspace Business Starter** | $6/user/month | Best UX. Comes with Gmail + Calendar + Drive + Meet. India INR billing. |
| **Microsoft 365 Business Basic** | $6/user/month | Same tier, OneDrive instead of Drive. |
| **Zoho Mail Forever Free Plan** | $0 for up to 5 users, 5 GB/user | **Truly free option.** Slower DX than Google but works. Indian company, supports `.in` domains natively. Best free path if you need real mailboxes before revenue. |
| **Migadu** | €19/year unlimited domains, unlimited mailboxes | Cheap if you ever want a lot of mailboxes. |

**Recommended path for IAAC launch:** stay on ImprovMX forwarding (free), `noreply@aegisz.in` as sender, single founder mailbox receives everything. Upgrade to Zoho Mail Free or Google Workspace only when you have a second teammate.

### How this maps to the backend config

The backend's `EMAIL_FROM` is the only thing that touches a `@aegisz.in` address from the IAAC side. Today's `config.py` default is:

```python
email_from: str = "IAAC Security <contact@aegisz.in>"
```

**Recommendation:** change the `EMAIL_FROM` env to `"IAAC Security <noreply@aegisz.in>"` for transactional mail. Reserve `contact@aegisz.in` for human inbound. Reasoning: people *do* reply to transactional emails; routing those replies to a `noreply` ImprovMX alias keeps your `contact@` inbox uncluttered.

```bash
# In .env (override the config default)
EMAIL_FROM="IAAC Security <noreply@aegisz.in>"
```

---

## 6. PostgreSQL database (REQUIRED, FREE TIER)

### Options

| Provider | Free tier | When to choose |
|---|---|---|
| **Self-host on the VPS** (Docker, already in `docker-compose.yml`) | Free — bound by VPS disk | **Default for IAAC.** The whole stack already comes up via `docker compose up`. |
| **Supabase** | 500 MB DB, 2 GB bandwidth, paused after 7 days inactivity | If you want managed backups and a clean UI |
| **Neon** | 3 GB storage, branching | If you want serverless Postgres with branching for staging |
| **Railway** | $5 credit/month | Burns out fast at scale |
| **Aiven** | None — paid only | Skip until enterprise |

### Recommended path

- **Pilot:** self-host on the VPS via the existing `docker-compose.yml`. Volume `postgres_data` is persistent.
- **First paid BFSI customer:** move to Neon ($19/month for 10 GB + point-in-time recovery) or stay self-hosted with `pgbackrest` + S3-compatible offsite backups (Backblaze B2 free 10 GB).

### Env vars touched

```bash
DATABASE_HOST=localhost
DATABASE_PORT=5432
DATABASE_USER=iaac
DATABASE_PASSWORD=<strong random>
DATABASE_NAME=iaac
# Or single URL:
# DATABASE_URL=postgresql+asyncpg://iaac:pw@host:5432/iaac
```

---

## 7. Redis (REQUIRED, FREE TIER)

### What IAAC uses Redis for

- Rate limiting (the FastAPI middleware stack has `RateLimitMiddleware`)
- WebSocket pub/sub for multi-worker broadcast
- Session / token revocation list cache

### Options

| Provider | Free tier | Notes |
|---|---|---|
| **Self-host on the VPS** | Free | Already in `docker-compose.yml`. Default. |
| **Upstash** | 10k commands/day, 256 MB | Serverless, REST-accessible, geo-replicated |
| **Redis Cloud** | 30 MB | Too small |

### Recommended path

- Self-host on the VPS for the pilot. Upstash if you want geo-replication later.

### Env vars touched

```bash
REDIS_HOST=localhost
REDIS_PORT=6379
# REDIS_URL=redis://localhost:6379
```

---

## 8. LLM provider (REQUIRED — pick one; FREE PATH AVAILABLE)

### What IAAC uses it for

- **Tier-1 intent classifier** — fast classification, every command, sub-150ms.
- **Tier-2 deep reasoning** — escalated cases, async, behind the obfuscation gate (<3% of commands).

### Options

| Provider | Cost | Recommended for |
|---|---|---|
| **Ollama self-hosted on VPS** | Free | **Default in `.env.example` (`LLM_BACKEND=ollama`).** Pull `qwen2.5-coder:1.5b` (~1 GB RAM) for Tier-1 and `qwen2.5-coder:3b` (~2 GB RAM) for Tier-2. Total ~3 GB RAM. Fits inside the Oracle Cloud 24 GB free tier with massive headroom. |
| **Groq free tier** | Free up to ~14k requests/day for Llama-3 / Mixtral | If you want hosted speed without paying. Free tier is generous enough for a pilot. |
| **Google Gemini free tier** | Free 15 req/min, 1,500 req/day on Gemini 2.5 Flash | Decent. Slower than Groq. |
| **Anthropic Claude** | Pay-as-you-go (~$0.25 / 1M input tokens on Haiku 4.5) | Best classification quality. Use this once revenue justifies it. |
| **OpenAI** | Pay-as-you-go (~$0.15 / 1M input on GPT-4o-mini) | Comparable to Claude Haiku on classification quality. |

### Recommended path

- **Pilot:** **Ollama self-hosted on the VPS**. Free, no API key, no rate limit, kept on-prem (a privacy story to BFSI buyers).
- **Once you have paid customers:** keep Ollama for Tier-1 (free, on-box, fast), switch Tier-2 to Anthropic Claude Haiku 4.5 (~$1–3 / month per active customer at typical volume).

### Env vars touched

```bash
LLM_BACKEND=ollama
OLLAMA_HOST=http://localhost:11434
# Or:
# LLM_BACKEND=anthropic
# ANTHROPIC_API_KEY=sk-ant-xxx
# LLM_BACKEND=openai
# OPENAI_API_KEY=sk-xxx
```

---

## 9. Google SSO (OPTIONAL, FREE)

### What it's for

`/api/auth/sso/google` — single-sign-on for org admins. Already wired in `config.py`. Not required; password + MFA still works.

### Setup

1. Go to `https://console.cloud.google.com/`.
2. Create a project (free).
3. OAuth consent screen → External → app name "IAAC".
4. Credentials → OAuth Client ID → Web Application.
5. Redirect URI: `https://iaac.aegisz.in/api/auth/sso/google/callback`.
6. Copy client ID + secret.

Cost: **$0**. Free unlimited unless you cross 100M users (you won't).

### Env vars touched

```bash
GOOGLE_CLIENT_ID=xxxxx.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=GOCSPX-xxxxx
GOOGLE_REDIRECT_URI=https://iaac.aegisz.in/api/auth/sso/google/callback
GOOGLE_WORKSPACE_DOMAIN=  # leave blank to allow any Google account
```

---

## 10. Payment gateway (REQUIRED ONCE YOU CHARGE, no flat fee)

### Choice (already decided in `devops.md` §4.4)

**Paddle as Merchant of Record.** Paddle handles VAT/GST/sales tax in 50+ jurisdictions; you don't have to incorporate a US or EU entity; Indian sellers get INR payouts via wire.

### Cost

- **No monthly fee.** Pay-as-you-earn.
- **5% + $0.50 per transaction.** Higher than Stripe (~3.4%), but includes global tax compliance, B2B invoicing, NET-30, chargeback handling. Worth it for an Indian-domiciled SaaS selling internationally.

### Setup (when you go live)

1. Sign Paddle Vendor Agreement (Indian entity with PAN + GSTIN, or sole-proprietor).
2. Create 4 prices in Paddle dashboard: `pilot` (free, 30-day), `standard`, `bfsi`, `enterprise`.
3. Store price IDs in `Plan.paddle_price_id`.
4. Configure webhook endpoint: `POST /api/webhooks/paddle`.
5. Store webhook secret in env.

### Env vars touched (not yet in `.env.example` — wave 3 of the migration plan)

```bash
PADDLE_API_KEY=pdl_live_xxxxx
PADDLE_WEBHOOK_SECRET=whsec_xxxxx
PADDLE_VENDOR_ID=xxxxx
LICENSE_PRIVATE_KEY_PATH=/etc/iaac/license_private.pem
LICENSE_PUBLIC_KEY_PATH=/etc/iaac/license_public.pem
```

### Indian-domestic alternative

- **Razorpay** as a second rail when an Indian BFSI buyer demands UPI + GSTIN on invoice. ~2% fee, INR only. Don't add this until you actually land an Indian BFSI buyer asking for it.

---

## 11. Monitoring + error tracking (OPTIONAL, FREE TIER)

### Recommended free stack

| Need | Provider | Free tier |
|---|---|---|
| Error tracking | **Sentry** | 5,000 errors/month, 1 user |
| Uptime monitoring | **UptimeRobot** | 50 monitors, 5-min intervals |
| Log aggregation | **Better Stack (Logtail)** | 1 GB/month, 3 days retention |
| Status page | **Better Stack** | Free 1 status page |
| APM (optional) | **Grafana Cloud** | 10k metrics, 50 GB logs, 14-day retention |

### Setup priority

1. Sentry first — every Python exception gets a stack trace.
2. UptimeRobot second — pings `/api/health` every 5 min, alerts you on Telegram / email when it dies.
3. Better Stack third — optional log drain via `LOG_DRAIN_URL`.

### Env vars touched

```bash
SENTRY_DSN=https://xxx@sentry.io/yyy   # add to backend + frontend
LOG_DRAIN_URL=https://in.logtail.com/  # optional
```

---

## 12. Object storage (OPTIONAL, FREE TIER)

### What you'd use it for

- Archived audit logs after the hot WORM-DB window (e.g. >90 days old, exported to immutable storage).
- Agent installer binaries (`.deb`, `.rpm`) served from a CDN.
- Customer-facing report PDFs (weekly digest, compliance export).

### Providers

| Provider | Free tier | Notes |
|---|---|---|
| **Cloudflare R2** | 10 GB storage, 1M Class-A ops/month, **zero egress fee** | **Recommended.** No egress fee is huge for log archive use cases. |
| **Backblaze B2** | 10 GB storage, 1 GB/day egress | Also good. |
| **AWS S3** | 5 GB free for 12 months | Expires. Don't choose. |

### When to add

Only when you actually need it — audit-log archive starts mattering for SOC 2 Type II. Skip until then.

---

## 13. CDN / DDoS protection (OPTIONAL, FREE)

### Cloudflare (free plan)

- Free CDN
- Free DDoS protection (volumetric + L7)
- Free WAF (with a 5-rule limit on the free plan, enough for basic OWASP coverage)
- Free analytics
- Free TLS at the edge
- Free `iaac-loader` artefact distribution if you put binaries on R2 behind Cloudflare

**Set up:** point Cloudflare nameservers, enable proxying (orange cloud) on the `iaac` record. Zero cost.

---

## 14. Git hosting + CI/CD (FREE)

### GitHub

- Free private repos
- **GitHub Actions:** 2,000 minutes/month free for private repos (unlimited for public)
- **GitHub Container Registry:** free for public images, 500 MB free for private
- **GitHub Releases:** free, hosts `.deb` / `.rpm` artefacts up to 2 GB per file

### What to set up

- Branch protection on `main`
- Required CI checks: `pytest`, `ruff`, `mypy`, `grep -r "backend\." iaac_agent/ && exit 1` (the IP-protection CI gate from §3.2 of `devops.md`)
- Auto-build Docker images on tag push, push to GHCR
- Auto-build agent `.deb` / `.rpm` on tag push, upload to GitHub Releases

---

## 15. Domain email auth (REQUIRED FOR DELIVERABILITY, FREE)

### SPF / DKIM / DMARC records

Without these, password-reset emails go to spam.

```dns
# Merged SPF (ImprovMX inbound forwarding + Resend outbound transactional)
# REPLACES the existing "v=spf1 include:spf.improvmx.com ~all" on aegisz.in
TXT @ "v=spf1 include:spf.improvmx.com include:_spf.resend.com ~all"
TXT resend._domainkey "..."                          # Resend gives you this verbatim
TXT _dmarc "v=DMARC1; p=quarantine; rua=mailto:dmarc@aegisz.in; pct=100; adkim=s; aspf=s"
```

All free. **For `aegisz.in` specifically**, these live in the Vercel DNS dashboard (current nameservers). Skip the Cloudflare DNS step unless you migrate nameservers per §0 Option B.

**SPF must be one combined record.** A domain can only have one SPF TXT record — multiple `v=spf1` records fail validation. Always merge `include:` mechanisms into one line.

### BIMI (optional)

Show your logo in Gmail. Free if you already have a verified DMARC `p=quarantine` or stricter. Requires a VMC (Verified Mark Certificate) — paid, ~$1.5k/year — only for the gold checkmark, plain logo is free.

---

## 16. Compliance certifications (FUTURE, PAID)

### When revenue justifies these

| Cert | Cost | When |
|---|---|---|
| **SOC 2 Type II** | ~$15k–30k for first audit (Vanta / Drata as compliance-automation, ~$8k/year + audit firm fee) | After 5 paying customers ask for it |
| **HIPAA BAA** | Free template + lawyer review (~$1k one-time) | When first healthcare customer signs |
| **DPDP Act 2023 (India)** | Free — internal policy + consent capture | At launch |
| **ISO 27001** | $20k–40k | Way later, enterprise stage |
| **GDPR DPA** | Paddle's DPA covers EU buyers free | At launch via Paddle |

---

## 17. Day-0 deployment checklist (free-tier path)

This is the minimum to get IAAC live on the public internet.

```
[ ] Domain — already own aegisz.in via Hostinger (expires 2027-05-08; enable auto-renew)
[ ] DNS — already on Vercel DNS; add `iaac.aegisz.in` A record in Vercel dashboard
        (or migrate to Cloudflare per §0 Option B — optional, can do later)
[ ] Create Oracle Cloud account, launch Always Free 4 vCPU/24 GB ARM VM
[ ] SSH in, install Docker + docker-compose-plugin + nginx + certbot
[ ] Clone repo to /opt/iaac
[ ] Copy .env.example → .env, fill in secrets:
        SECRET_KEY (run: python -c "import secrets; print(secrets.token_hex(32))")
        DATABASE_PASSWORD (random)
        SUPER_ADMIN_BOOTSTRAP_EMAIL + PASSWORD
        PUBLIC_URL = https://iaac.aegisz.in
        FRONTEND_BASE_URL = https://iaac.aegisz.in
[ ] Sign up Resend (free), verify aegisz.in domain
        In Vercel DNS dashboard:
          - REPLACE existing SPF with:
              "v=spf1 include:spf.improvmx.com include:_spf.resend.com ~all"
          - ADD DKIM TXT resend._domainkey  (value from Resend verification screen)
          - ADD DMARC TXT _dmarc  "v=DMARC1; p=quarantine; rua=mailto:dmarc@aegisz.in; pct=100"
        .env values:
          EMAIL_PROVIDER=resend
          RESEND_API_KEY=re_xxx
          EMAIL_FROM="IAAC Security <noreply@aegisz.in>"
[ ] ImprovMX (already configured for aegisz.in) — add aliases:
        noreply@, contact@, support@, security@, dpo@, dmarc@, billing@, abuse@
        All forwarding to single founder Gmail.
[ ] (Optional) Google OAuth — create OAuth client, fill GOOGLE_CLIENT_ID + SECRET
[ ] docker compose up -d --build
[ ] docker compose exec backend python -m alembic upgrade head
[ ] docker compose exec backend python seed_super_admin.py
[ ] Pull Ollama models:
        docker compose --profile ollama up -d ollama
        docker compose exec ollama ollama pull qwen2.5-coder:1.5b
        docker compose exec ollama ollama pull qwen2.5-coder:3b
[ ] sudo cp deploy/nginx/iaac.conf /etc/nginx/sites-available/iaac.conf
[ ] sudo ln -s /etc/nginx/sites-available/iaac.conf /etc/nginx/sites-enabled/iaac.conf
[ ] sudo certbot --nginx -d iaac.aegisz.in
[ ] Sign up Sentry (free), add SENTRY_DSN to .env
[ ] Sign up UptimeRobot (free), add a monitor for https://iaac.aegisz.in/api/health
[ ] Open https://iaac.aegisz.in → login with super-admin creds → rotate password → enrol MFA
[ ] Test forgot-password flow: trigger from /login, confirm email arrives, click link, set new password
[ ] Test email verification: register a test org, confirm verify email arrives, click link
```

**Total ongoing cost: ~$9/year (domain only).**

---

## 18. Cost ladder as you grow

| Stage | Monthly cost | Components |
|---|---|---|
| **Pilot (0 paying customers)** | ~$1/mo (domain prorated) | Everything on free tiers |
| **First 3 paid customers** | ~$1/mo | Still on free tiers |
| **5–20 paid customers** | ~$30/mo | Upgrade VPS to Hetzner CX32 (€8/mo), Resend $20/mo for 50k emails, Sentry stays free |
| **20–50 paid customers** | ~$150/mo | Managed Postgres (Neon $19/mo), bigger VPS or 2-node setup ($30–50), Resend $50/mo, Sentry Team $26/mo, Anthropic Claude Haiku ~$30/mo aggregate Tier-2 |
| **50+ paid customers** | $500/mo+ | k3s cluster, managed Postgres with HA, dedicated LLM compute |

Revenue at Standard tier ($15/agent × ~10 agents/customer × 20 customers) = **$3,000/month**. Gross margin at the 20-customer point: **~95%**. Plenty of room.

---

## 19. APIs / accounts to create (consolidated checklist)

Concrete list of every external account you'll touch.

### Day-0 (required for pilot)

| Service | What you sign up for | Cost |
|---|---|---|
| **Cloudflare** | Domain (Registrar) + DNS + free WAF | $9/year |
| **Oracle Cloud** | Always Free VM | $0 |
| **Resend** | Transactional email | $0 |
| **Let's Encrypt** | TLS cert (via certbot, no UI signup) | $0 |
| **GitHub** | Private repo + CI + container registry + releases | $0 |
| **Sentry** | Error tracking | $0 |
| **UptimeRobot** | Uptime monitoring | $0 |

### Day-30 (when you start charging)

| Service | What you sign up for | Cost |
|---|---|---|
| **Paddle** | Payment gateway + Merchant of Record | 5% + $0.50 per transaction |
| **Google Cloud Console** | OAuth client for SSO | $0 |

### Day-90+ (as scale demands)

| Service | What you sign up for | Cost |
|---|---|---|
| **Anthropic** | Claude Haiku for Tier-2 | Pay-as-you-go |
| **Cloudflare R2** | Audit-log archive + agent artefacts | $0 (free tier covers it for a long time) |
| **Vanta or Drata** | SOC 2 compliance automation | $8k–12k/year (when audit-required) |
| **Razorpay** | INR/UPI rail for Indian BFSI | 2% per transaction (only if a customer demands it) |

---

## 20. The honest answer to "can we do this free?"

**Yes.** A pilot deployment of IAAC — backend, frontend, Postgres, Redis, Ollama for both LLM tiers, TLS, working forgot-password, working email verification, working SSO, working monitoring, working uptime alerts — runs at:

**~$1/month** (just the prorated domain registration).

The only thing you pay for in cash before you have revenue is the domain. Everything else is on free tiers. Once revenue starts, you pay Paddle a percentage of what you earn (not a flat fee), so the cost grows with the business, never ahead of it.

That is the deployment plan.
