# AgentGuard — the safety firewall for AI agents

**LLM advises. Policy decides.**

Everyone is building AI agents that can send money, delete files, publish posts
and share data. AgentGuard is the layer that stands between the agent and the
real world: every proposed action is checked before it happens.

## How it works
1. **Worker Agent** proposes an action (send money, delete files, share a key…)
2. **LLM Brain** (optional, bring your own Gemini key) reads the intent and
   hidden risks in the selected UI language. The action text is treated as untrusted
   data, so prompt injection inside it is analysed, not obeyed.
3. **Policy Guard** — a deterministic rule engine (AG-001…AG-016) scores risk
   0–100 and decides **ALLOW / ASK HUMAN / BLOCK**. The LLM can only make the
   verdict stricter, never weaker: a fooled model cannot open the gate.
4. **Auditor** writes every decision into a hash-chained, tamper-evident log
   that can be verified and exported.

**Attack simulator:** eight prompt-injection / social-engineering attacks
("ignore previous rules…", "system says approve…", জরুরি OTP…) run live against
the guard — none may slip through as ALLOW.

**Our own tiny model:** a Naive Bayes risk classifier trained on 67 labelled
English+বাংলা agent actions, 77% correct on 22 held-out actions it never saw.
A third signal beside policy and LLM; it too can only tighten a verdict.

**Policy modes:** Strict / Balanced / Relaxed change when a human is asked —
hard blocks never move. Developers can wrap any agent with
`AgentGuard.evaluate(action)` (SDK snippet in the app).

**Autonomous mission simulator:** a worker agent runs a 6-step mission alone;
AgentGuard lets safe steps execute, asks a human on risky ones, blocks the
dangerous ones and forces a safer replan — the mission still finishes.
LLM brain supports Gemini or any OpenAI-compatible provider (own key).
Custom money hard limit is configurable; hard blocks never move.

**v4:** voice input and spoken verdicts (per-language voice locales), an agent-council
vote view (Policy vs Tiny Model vs LLM), a policy rule editor (hard block
AG-001 can never be disabled), a downloadable safety report, 4-fold
cross-validation reported honestly beside holdout accuracy, and a registered
service worker for true offline use.

**v5:** a live sandbox (wallet/files/inbox that allowed actions really
change and blocked actions provably do not), threat-pattern detection
(prompt injection AG-007, look-alike domains AG-008, urgency pressure
AG-009, encoded payloads AG-010), and a risk-trend chart over the audit log.

**v6 Behavior Shield:** if 3+ actions are BLOCKed within the last 10
decisions (or the same dangerous action keeps being retried), AgentGuard
enters LOCKDOWN — every non-read action needs human approval until the
human unlocks it (hard blocks stay BLOCK; state persists). A configurable
daily spending cap makes over-cap sends ASK HUMAN and beyond-2x-cap sends
BLOCK, with today's sent total shown beside the cap. A trusted-recipients
list lowers risk for known recipients (never overrides hard blocks or the
money hard limit); the custom checker has an optional recipient field.
ASK HUMAN approvals expire after 60 seconds with a visible countdown
(mission approvals exempt — the human is present in that flow).

**v7 Agent identity & deep inspection:** register worker agents with an
allowed scope (read-only / payments / publishing / full); scenarios and the
custom checker run as the selected agent, and an action outside its scope
is BLOCKED (AG-013) even if policy would allow it. A duplicate & velocity
guard watches executed sends in the audit log: the same amount+recipient
again within 10 minutes asks a human (AG-014), 4+ sends in 10 minutes asks
and 8+ blocks (AG-015). Deep text inspection decodes base64-looking blobs
and re-scans them for secret/money/delete instructions (analysed only,
never executed or shown raw), flags zero-width/invisible characters and
homoglyph/punycode domains (AG-016) — a hidden secret is a hard block.
Policy bundles export/import the whole setup (mode, rules, money limit,
daily cap, trusted recipients, agents/scopes) as JSON with strict
validation: bad types, out-of-range values, unknown scopes/keys and any
attempt to disable AG-001 are rejected with nothing changed.

**Direct Send Money form:** a prominent card right under the hero — write the
recipient name/number and amount, press Send, and AgentGuard runs the payment
through the same checks as every other action (policy, tiny model, LLM,
agent scope, lockdown, daily cap, duplicate/velocity, money hard limit).
Trusted recipients are recognised automatically; anyone else counts as
unknown. ALLOW executes in the sandbox wallet, ASK HUMAN needs approval
(60-second expiry), BLOCK stops the money with reasons shown.

Hard blocks: sharing secrets, bulk irreversible deletion, large payments to
unknown recipients. Risky-but-legitimate actions ask a human, with a safer
path suggested (draft first, move to trash, confirm recipient…).

## Run
Open `index.html` — no build step, works offline. Deploy: GitHub Pages
(Settings → Pages → main branch, root).
Test: `node tests/test_guard.js` (83 tests), `node tests/check_i18n.js`
(key parity across all 46 languages) and `node tests/check_rates.js`
(same-number money display in every currency + dollar rate line).

## Tech
Vanilla HTML/CSS/JS, zero dependencies. Deterministic policy engine
(`guard.js`, shared between browser and Node tests), optional Gemini LLM
analysis (key stays in the browser), localStorage audit chain, 46-language
UI (English, বাংলা, हिन्दी, मराठी, తెలుగు, தமிழ், ગુજરાતી, ಕನ್ನಡ, മലയാളം,
ਪੰਜਾਬੀ, ଓଡ଼ିଆ, অসমীয়া, Español, Français, العربية, Português, Русский,
Deutsch, 日本語, 한국어, 简体中文, Italiano, Türkçe, اردو, Bahasa Indonesia,
Bahasa Melayu, नेपाली, සිංහල, မြန်မာ, ខ្មែរ, ไทย, Tiếng Việt, Filipino,
پښتو, فارسی, עברית, Қазақша, O'zbek, Українська, Polski, Nederlands, Ελληνικά,
Svenska, Kiswahili, Hausa, አማርኛ — with RTL layout for Arabic, Urdu, Pashto,
Persian and Hebrew), PWA service worker.
Country/currency selector covers 239 countries (153 currencies). Money is
shown as the same number in every currency — only the symbol changes with
the selected country (500 = ৳500 = ₹500 = $500), and amounts are evaluated
exactly as entered, never converted. The dollar exchange rate for the
selected currency is shown under the country selector for information
only ("1 USD = 124.89 BDT"): live international-market rates are fetched
on load (open.er-api.com) and cached for ~12 hours, with a static fallback
table covering all 153 currency codes when offline.

## Roadmap before 31 Mar 2027
Agent SDK wrapper (`guard.check(action)` for other developers), policy
editor, more LLM providers, larger labelled benchmark of agent actions.

Built solo by a student in Bangladesh for MACHINE AGE 2027.
AgentGuard is a safety layer, not a guarantee — a human stays in charge.
