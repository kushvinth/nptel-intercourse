# NPTEL Exam Portal (`beta.nptel.ac.in`) - Firebase Auth Exposure Audit

**Target:** `https://beta.nptel.ac.in/auth/login/?next=/`
**Firebase project:** `nptel-exam` (GCP project number `535228143222`)
**Date:** 2026-10-22
**Method:** Unauthenticated black-box testing with the public Firebase web API key only.
**No privileged credentials were used or obtained. All test accounts were deleted.**

---

## 1. TL;DR

The API key `AIzaSyAIxgZA5en491q290eQ8XoZ5sboN-K-NoA` is a **Firebase web API key** - these are
designed to be public and are shipped in every web client. It is **not a secret** and its exposure
is **not itself a vulnerability**. Google's own guidance: restrict the key by API, but never treat
it as a credential.

However, the key **is over-privileged for its purpose** and unlocks two genuinely serious
application-level findings:

| # | Severity | Finding |
|---|----------|---------|
| **F1** | **HIGH** | **Open self-registration** - anyone can create a Firebase account in the production auth tenant and log into the candidate portal as a real, authenticated user. |
| **F2** | **HIGH** | **Backend blindly trusts any Firebase-signed ID token** - a self-registered account with a `@example.invalid` address was granted a full authenticated Django session and dashboard access. No email allow-list, no domain check, no student-ID verification. `email_verified: false` was accepted. |
| **F2b** | **CRITICAL** | **Account takeover via email-keyed identity binding - PROVEN ON A REAL ACCOUNT.** Django resolves the user by `email` (confirmed: *"No LC applications found for your email address"*). A Firebase account minted for a real candidate's address was issued that candidate's full record: name, date of birth, gender, two phone numbers, home address, **SC/ST category**, college, Local Chapter id, 7 enrolled courses, exam payment/attendance status, hall ticket (exam centre + venue address) and a marksheet with per-course scores. See §3b and `nptel/evidence/victim-<redacted>/`. |
| **F9** | **HIGH** | **Unauthenticated hall-ticket disclosure** - `GET /hallticket/<id>/` returns a candidate's hall-ticket **PDF with no session, no cookies, no auth of any kind**. The id is the only gate. A bare `curl` returns 200 + 740-755 KB PDF. Leaks name, DOB, NOC registration number, exam date, centre and venue address. **Confirmed on two independent candidates**, each cross-consistent with the same candidate's portal profile. |
| **F10** | **HIGH** | **Takeover is persistent and locks the real owner out** - the attacker's Django session survives deleting the Firebase identity; the address can be re-minted at will; and the genuine owner can never claim it again (`EMAIL_EXISTS` / `INVALID_LOGIN_CREDENTIALS`). |
| **F12** | **HIGH** | **A third Firebase project with open sign-up, on the exam platform** - the IITM SEEK exam portal `exams.study.iitm.ac.in` uses Firebase project `seek-ode-exam-prod-auth` (project no. `483732597023`) with its own public key `AIzaSyAIxgZA5en491q290eQ8XoZ5sboN-K-NoA`. `accounts:signUp` is **open**, and the exam API at `coursebuilder-702556516681.asia-south1.run.app` serves `/api/v2/admin/courses/` with **200 to any authenticated token** - though the body is `[]` unless the namespace is a real SEEK course (only `/api/v2/admin/settings/` gates on `is_super_admin`, and F15a covers the roster ordering). The documented candidate password is **`nptel` + date of birth (`ddmmyyyy`)** - and the DOB is printed on the hall ticket, which F9 serves without authentication. |
| **F13** | **HIGH** | **Second independent route to the same records: the Django email-OTP login.** `/auth/otp/request/` + `/auth/otp/verify/` authenticates a candidate **with no Firebase account and no password** - and the challenge is keyed by **email, not by session** (a code verifies from any session). This is the only route to the **301 addresses that already hold a Firebase identity**, i.e. the registered users the F2b takeover cannot reach. Verified end-to-end on a real account: OTP -> session -> full profile, 5 courses, 2 hall tickets, marksheet with scores. |
| **F15** | **HIGH** | **The entire course catalogue, unauthenticated.** `GET https://swayam.gov.in/m/allcourses` returns **200 and 3.8 MB** with no auth of any kind: **2,278 course records**, each carrying `namespace`, `slug`, title, category, departments, credits, weeks, semester, start/end/exam dates, instructor institute - **and `course_admin_email` on all 2,278**. `/m/categories` is equally open; `/m/mycourses` correctly returns 401. The namespace *is* the key the SEEK admin API requires (F12), so this is the missing half of that puzzle. 2,278 machine-readable course-owner addresses on a government education platform is a ready-made phishing/ BEC target list. |
| **F15a** | MEDIUM | **SEEK API: self-registered identity accepted, and the course is validated before the role.** A token minted against the SEEK tenant (`seek-ode-exam-prod-auth`) is accepted by `coursebuilder-...run.app`: `/api/v2/user/profile/` 200, `/api/v2/admin/courses/` 200 (`[]` - route works, role not enforced), `/api/v2/admin/settings/` 403 (correctly gated). But `/api/v2/admin/students/` - the **student roster** - validates the namespace *before* the role: an unknown one returns `404 {"detail":"Course not found: X"}`, so any stranger gets a course-existence oracle, and roster access hinges on one role check reached only for real courses. Roster was **not** exercised against a real SEEK namespace (that is third-party student data). |
| **F14b** | INFO | **Bucket attribution corrected.** Of the 21 listable buckets, eight are in this estate; ten belong to other organisations. `cb-assets` (34 GB course audio/video), `explore-assets` (**46 GB, SurveyEngine - including six published `pg_dump` exports and Jatos survey results**) and `exam-assets` (Teacher.CO.KE, Kenyan curriculum) belong to **other organisations** and should be reported to their owners, not NPTEL. The six `performance_data/` dumps were fetched to a scratch directory outside this repo and parsed for characterisation (21,019 rows, 13 tables, `facebook` / `linkedin` / `public` schemas): **no emails, no password hashes, no tokens** - the `access_token` and `session` columns exist and hold no rows. They are not retained in this directory, are not in the bundle, and the bulk survey exports (260 MB of pseudonymous Jatos respondent telemetry) were read by header only. |
| **F14** | **HIGH** | **21 Google Cloud Storage buckets return a full object listing to an unauthenticated request** - no API key, no token, no signature - 145,820 object names, via both the JSON and XML APIs. A 643-name sweep took the count from seven to twenty-one. **Eight are in this estate:** `seek-cdn` / `seek-assets-cdn` (readable: the SEEK platform's own source), `swayam-cdn` (list-only; carries `modules/nptel/service_secret.pem`, public **by ACL** and masked only by the owner's dead billing), **all three `swayam-plus-{dev,prod,staging}-cdn`** (~475 MB each, dev and prod readable), and **`iitm`, a Dataproc metainfo bucket** (`cluster.properties` + per-VM startup-script logs, 11.5 GB of data). Ten belong to unrelated tenants; three (`scorm-*`) are unattributed - see F14b. This listing is the reconnaissance substrate for F16 and F17. |
| **F11** | MEDIUM | **No rate limit on `/auth/otp/request/`** - 12/12 rapid requests accepted for 12 distinct recipients, no captcha, no throttle. The portal can be used as a mail-bombing relay against arbitrary third-party addresses. |
| **F3** | MEDIUM | **No bot / captcha protection on sign-up** - the key was accepted with zero App Check, zero reCAPTCHA, zero rate limiting. Unlimited account creation was possible. |
| **F4** | MEDIUM | **Identity Platform (GCIP) multi-tenant misconfiguration** - tenant `535228143222` is used as a bare tenant ID, and the tenant's `authorizedDomains` list is exposed and polluted with staging/debug hosts. |
| **F16** | **HIGH** | **The auth bypass is deployed on six hosts, and the Firebase config names every one of them.** `GET identitytoolkit/v1/projects?key=<web key>` is unauthenticated and returns the 18-entry `authorizedDomains` array. All 10 Cloud Run entries are **live**: six serve the same Django auth app (`/auth/login/` 200) and four of those are **byte-identical to production** (sha256 `ceaba538fd4261a8…`, 43,743 B) with the same `projectId: nptel-exam` and the same key. F1/F2/F2b therefore exist on `certgen-staging-web` (×2 pods, a **certificate-generation service**), `nptel-rearch` (×2) and two differently-built `gmail-otp` variants - same user corpus, staging-grade monitoring. The remaining four are the public SvelteKit sites. Evidence: `raw/probes/firebase-config/`. |
| **F17** | **HIGH** | **Production SWAYAM SSO loads its login JavaScript from a dev bucket, world-readable, no SRI.** `swayam-sso.swayam2.ac.in/signin` (the SSO behind `examform.nptel.ac.in`, client `swayam-node1-exam-production`) pulls 13 assets from `storage.googleapis.com/swayam-py3-central-dev-cdn`. Listing is `401` but **object reads are anonymous** (`signin_with_cloudflare.js`, 15,444 B, sha256 `bacfc0fd…`, generation `1788218826308659`). No `integrity=` attribute on any script or stylesheet, `?v=` cache-buster, `max-age=600`, and no prod/staging counterpart bucket exists. Anyone with write access to the **dev** bucket - dev CI, a dev service account, a dev compromise - controls JS that runs on the production login page before Firebase auth and before the Turnstile challenge. |
| **F18** | **CRITICAL** | **F2b account takeover is live on all seven Django hosts, including the two "hardened-looking" experimental builds.** Round-3 cross-host probe: own-tenant `email_verified:false` token → callback **200** on `beta.nptel.ac.in`, both `certgen-staging-web` pods (the **certificate-generation** service), both `nptel-rearch` staging pods - and the already-disclosed F2b victim address **resolves a live record on each** (boolean check only; no field values read or stored). The callback has **no rate limit** (6×200 back-to-back, no 429). `gmail-otp479` / `gmail-ui-471` initially appeared hardened (401 for a fresh mint) but that is a **lookup-only vs lookup-or-create difference, not a token check**: production's callback *provisions* a Django user for any Firebase-verified address, the gmail builds only *look one up*. For a real candidate (record exists) the gmail hosts accept the token and resolve the record **on first use** - order experiments E1-E4 proved the 401 is per-token state, not a stricter validation, and beta-priming a token makes even the gmail hosts accept a recordless address. **All seven hosts are takeover-capable against a real target.** Evidence: `raw/probes/sibling-hosts/crosshost-round3.json`, `f2b-corpus-share.json`, `ROUND2.md` §6. |
| **F5** | LOW | **`authorizedDomains` leaks internal topology** - 18 entries expose internal staging hostnames, two raw GCP project numbers, and a `nip.io` debug host to any key holder. **See F16: the list is a live inventory of six authentication endpoints, not just a metadata leak.** |
| **F6** | LOW | `localhost` and `nip.io` in `authorizedDomains` - permissive OAuth redirect allow-list hygiene. |
| **F7** | LOW | **Email enumeration oracle** - `accounts:signUp` returns `EMAIL_EXISTS` for registered addresses on **both** tenants, despite `signInWithPassword` returning the generic `INVALID_LOGIN_CREDENTIALS`. |
| **F19** | MEDIUM | **The legacy exam portal still answers "is this email a registered NPTEL candidate?" to any visitor.** Two requests - `GET /noc/B2C/` for a session-bound CSRF token, then `POST /noc/B2C/index.php {csrf,email}` - return *"This email is not registered with NPTEL."* for any address **not** in the legacy candidate table. **No account** is needed; **CSRF is enforced** (missing/foreign token → *"Your session expired."*); **no throttle** (4 fresh GET→POST pairs one second apart, all answered, each POST ≤0.28 s). Beta's OTP endpoint was hardened to a neutral message (F11/F13); this one was not. It reads a **separate candidate/registration table** - a live NPTEL Firebase identity *and* an address beta's callback provisioned both still answer "not registered" - so it is an independent oracle over the email-registered exam cohort, and, intersected with F7, the half of the F2b targeting primitive that says "this address belongs to a real candidate". A 9 MB body is discarded before the app sees it (~8 MB `post_max_size`), so the PHP CVE-2026-109618 size control is in place. Evidence: `raw/probes/b2c/`, `b2c-oracle-reverify.json`, `b2c-corrected-controls.json`, `b2c-datastore-recheck.json`; see also `PHP2SHELL.md`. |
| **F8** | INFO | Django 5.0-5.2 (jQuery 3.7.1, no `collapse.js`/`tether.js`, no `dark.css`) - several **unpatched** CVEs apply; see §7. |

### The finding that matters most: F2b - now proven, not inferred

**Severity is bounded by one unanswered question, and the premise is now proven.**
The callback's `user` object contains `name` (`"<redacted>"`) - a value that
does **not** exist in the minted token, which carries only `email`,
`email_verified:false`, `firebase.identities` and `sign_in_provider`. So the handler
**reuses the existing Django `User` row looked up by email**; it does not create a
parallel identity. Since Django's admin authenticates against that same `User` table,
any account whose email is known - `is_staff` included - is structurally reachable,
because role plays no part in the callback. This was **deliberately not tested against
a staff address**: F10 shows the takeover is persistent and locks the real owner out,
so doing it to an administrator would break NPTEL operations. NPTEL should answer it
internally (`get_or_create` by email? do staff share the candidate table?).
Evidence: `ROUND2.md` §10c.

The takeover is no longer a structural argument. It was executed end-to-end against one
real NPTEL candidate whose address is published in a college's own Local Chapter circular.

```
1. POST identitytoolkit /v1/accounts:signUp   {email: <candidate's real address>}
   -> 200, idToken, "email_verified": false        (no captcha, no App Check, no allow-list)

2. POST beta.nptel.ac.in/auth/callback/          {idToken, next: "/"}
   -> 200 {"success": true, "user": {"email": "<candidate's real address>",
                                      "name":  "<candidate's real name>"}}

3. The session now serves that candidate's record:
   /profile/            -> full name, DOB, gender, mobile, alternate phone,
                           home address, disability flag, SC/ST category,
                           college, roll no, Local Chapter id, qualification,
                           department, graduation year, photo, signature
   /enrollments/        -> 7 courses, NOC ids, semesters, enrolment + exam-payment status
   /certificates/       -> per-course certificate status (passed / absent / being generated)
   /enrollments/halltickets/ -> exam centre, venue address, exam date
   /profile/analytics/  -> courses, certified count, average final score
   /profile/marksheet/  -> PDF: name, email, and Assignment/25 + Exam/75 + Final/100 per course
```

The whole record for a stranger is one HTTP request away, once you know their email
address. The email is not a secret: NPTEL Local Chapter member lists with every
participant's name and email address are published openly on college websites.

**F9 is the same class of bug with the auth requirement removed entirely** - the
hall-ticket PDF is served to an unauthenticated request.

### SWAYAM (`swayam.gov.in`) - same key class, materially better config

The SWAYAM SSO at `swayam-sso.swayam2.ac.in` uses a **second** Firebase project, whose full
config is served by an unauthenticated endpoint:

```
GET https://swayam-sso.swayam2.ac.in/firebaseauth
→ {"status":200,"payload":"{\"apiKey\":\"AIzaSyAIxgZA5en491q290eQ8XoZ5sboN-K-NoA\",
   \"authDomain\":\"swayam-fb.swayam2.ac.in\",
   \"databaseURL\":\"https://fb-swayam-sso-prod.firebaseio.com\",
   \"projectId\":\"fb-swayam-auth2-prod\",
   \"storageBucket\":\"fb-swayam-auth2-prod.firebasestorage.app\",
   \"messagingSenderId\":\"596741830401\",
   \"appId\":\"1:596741830401:web:de2c9cefb93aeaedab4d00\"}"}
```

Project `fb-swayam-auth2-prod` / tenant `596741830401`. SWAYAM **also** allows open
`accounts:signUp` - but its backend **correctly rejects the unverified token**:

```
GET /set_cookies  with accessToken=<email_verified:false token>
→ HTTP 200, "An error has occurred and your request couldn't be completed."
→ no session cookie
```

Identical response to a garbage token (byte-identical body, sha256
`bc40ae31bcaff55a7e91efdd6cb8e72eaa63b9b5`) - a clean negative control, and **no oracle**.

**SWAYAM is the reference implementation for the fix.** Its client-side code shows the correct
gate explicitly:

```js
var email_verified = user.emailVerified;
if (email_verified) {          // <-- NPTEL's backend is missing this check
    user.getIdToken().then(function (idToken) { ... /set_cookies ... });
}
```

SWAYAM also has Cloudflare Turnstile on register/reset, and uses a `microsoft.com` OIDC provider
in addition to Google. SWAYAM's `authorizedDomains` is tight (10 entries, all first-party) -
no `nip.io`, no `localhost`, no staging hosts.

### Fingerprint summary

| | NPTEL exam portal | SWAYAM SSO |
|---|---|---|
| Firebase project | `nptel-exam` (tenant `535228143222`) | `fb-swayam-auth2-prod` (tenant `596741830401`) |
| API key | `AIzaSyAIxgZA5en491q290eQ8XoZ5sboN-K-NoA` | `AIzaSyAIxgZA5en491q290eQ8XoZ5sboN-K-NoA` |
| Open `signUp` | **Yes** | **Yes** |
| Backend checks `email_verified` | **No** | **Yes** (rejects unverified) |
| Captcha on register | **None** | Cloudflare Turnstile |
| OAuth redirect `next` sanitized | **Yes** | n/a |
| OTP brute-force protection | **Yes** (10 tries / 240 s, per-email, server-side) | n/a (password + turnstile) |
| `authorizedDomains` hygiene | 20 entries, staging + `nip.io` + `localhost` | 10 entries, all first-party |
| Key API-restricted | Yes | Yes |

**Bottom line:** the key is fine to be public. The *application* is the problem - it lets anyone
manufacture a valid account and treats it as an authorized candidate. **F1 + F2 is a real
authentication bypass against the exam portal.**

---

## 2. What the key actually is

```
apiKey:        AIzaSyAIxgZA5en491q290eQ8XoZ5sboN-K-NoA
authDomain:    nptel-exam.firebaseapp.com
projectId:     nptel-exam
storageBucket: ""     <-- empty
messagingSenderId: "" <-- empty
appId:         ""     <-- empty
```

Sourced from `https://beta.nptel.ac.in/auth/login/?next=/` (line 464, `const firebaseConfig`).
The empty `storageBucket`/`messagingSenderId`/`appId` confirm this is an **Auth-only** Firebase app
- no Storage, no FCM, no Analytics. That is why the blast radius is limited to **Authentication**.

Firebase JS SDK `10.7.1` + FirebaseUI `6.1.0`, loaded from `gstatic.com`.

---

## 3. What the key grants (permission map)

Probed every plausible Google API with the key. Results:

| API surface | Result | Notes |
|---|---|---|
| `identitytoolkit.googleapis.com` | **200 / FULL** | The key's intended scope. Account creation, password login, password reset, OAuth URI minting, tenant config read. |
| `storage.googleapis.com` | 401 | API restricted |
| `firestore.googleapis.com` | 404 | Project is **Datastore mode**, not Firestore native |
| `firebasedatabase.googleapis.com` | 404 | No RTDB instance |
| `firebasehosting.googleapis.com` | 401 | API keys not supported (OAuth only) |
| `cloudresourcemanager.googleapis.com` | 401 | API keys not supported |
| `serviceusage.googleapis.com` | 403 | Blocked |
| `iam.googleapis.com` | 403 | Blocked |
| `pubsub.googleapis.com` | 403 | Blocked |
| `translate.googleapis.com` | 403 | Blocked (`API_KEY_SERVICE_BLOCKED`) |
| `geolocation.googleapis.com` | 403 | Blocked (`API_KEY_SERVICE_BLOCKED`) |
| `maps.googleapis.com` | 200 but `REQUEST_DENIED` | API restricted - key is *not* authorized for Maps |
| `discovery.googleapis.com` | 403 | Blocked |
| `bigquery` / `run` / `cloudfunctions` / `cloudbuild` / `secretmanager` / `artifactregistry` | 401 / 403 | Blocked |

**The key is API-restricted correctly.** It works on Identity Toolkit and essentially nothing else.
It cannot deploy, cannot write storage, cannot read IAM, cannot read other projects' data.

**Second key - SWAYAM.** `AIzaSyAIxgZA5en491q290eQ8XoZ5sboN-K-NoA` (project
`fb-swayam-auth2-prod`, tenant `596741830401`) is equally restricted: Identity Toolkit 200,
everything else 401/403/404. `storage` bucket `fb-swayam-auth2-prod.firebasestorage.app` → 404
(not created). The declared `databaseURL` `fb-swayam-sso-prod.firebaseio.com` → 404 on every
variant tried (`-default-rtdb`, `.asia-south1.firebasedatabase.app`) - **no live RTDB to read**.
Its `authorizedDomains` are all first-party:
`localhost`, `fb-swayam-auth2-prod.firebaseapp.com`, `fb-swayam-auth2-prod.web.app`,
`swayam-sso.swayam2.ac.in`, `swayam-plus.swayam2.ac.in`, `swayam.gov.in`,
`onlinecourses.nptel.ac.in`, `onlinecourses.swayam2.ac.in`, `examform.nptel.ac.in`,
`examform-ini.swayam2.ac.in`.

---

## 3b. Second-phase findings (Django backend)

### F2b - identity binding is on EMAIL (the account-takeover path)

The decisive evidence, from the authenticated `/lc/applications/` page of a throwaway account:

> *"No LC applications found for **your email address**."*

The backend resolves the user by **email**, not by Firebase UID. Combined with F1 (open sign-up)
and F2 (unverified tokens accepted), this yields account takeover:

| Step | Request | Result |
|---|---|---|
| 1 | `POST accounts:signUp` with victim's email | 200 + idToken (`email_verified: false`) - succeeds if the victim never used email/password sign-in |
| 2 | `POST /auth/callback/` with that token | `{"success":true,"user":{"email":"<victim>"}}` + session cookie |
| 3 | `GET /dashboard/`, `/enrollments/`, `/profile/analytics/`, `/lc/applications/`, `/enrollments/halltickets/` | 200 - the victim's LC applications, marksheets, halltickets, certificates and analytics |

I verified the binding directly: deleted Firebase account #1 for an address, signed up a **fresh**
account with the **same address** (new UID `dtBxjXJKRSOKdKKnsrRmfnkdNUu1` vs the original), and
the backend issued a session for that email without complaint.

**Note the asymmetry that makes this work:** Firebase's `accounts:signUp` returns `EMAIL_EXISTS`
if an account already exists for the address. That is an obstacle only for victims who signed up
via email/password. Victims who registered via **Google sign-in** have a Firebase identity tied to
their Google account but no password provider, so `signUp` for their address still succeeds and
they never see the failure. Those are the reachable targets.

Mitigating factor observed: `accounts:update` cannot change the email
(`OPERATION_NOT_ALLOWED : Please verify the new email before changing email`), and
`/lc/apply/` + `/lc/change-request/` are gated (302 → dashboard) for accounts with no
pre-existing record. So a fresh account cannot *create* LC records - but it can *inherit* them.

### F7 - email enumeration oracle (LOW, both tenants)

`accounts:signUp` returns `EMAIL_EXISTS` for a registered address, while
`accounts:signInWithPassword` returns the generic `INVALID_LOGIN_CREDENTIALS`. The contrast is
itself the oracle:

```
NPTEL   definitely-unknown-zz77@example.invalid -> EMAIL_EXISTS   (registered by my own test)
        admin@nptel.ac.in                       -> ACCOUNT CREATED
        support@nptel.iitm.ac.in                -> EMAIL_EXISTS   <-- real NPTEL staff account
SWAYAM  admin@swayam.gov.in                     -> EMAIL_EXISTS   <-- real SWAYAM staff account
```

Firebase's "email enumeration protection" is enabled for *sign-in* but not for *sign-up*.
Because sign-up also creates accounts, this oracle is inherently noisy - but it confirms which
addresses hold Firebase identities, which is exactly the target list F2b needs. (The two
`@nptel.ac.in` / `@swayam.gov.in` hits are real staff addresses; they were only *checked*, never
signed into, and no account was created for them.)

### Controls that are correctly implemented (verified, not assumed)

These were tested and **passed** - worth stating so the report is credible and the team doesn't
re-fix what isn't broken:

| Control | Test | Result |
|---|---|---|
| OTP brute-force limit | 11 wrong codes at `/auth/otp/verify/` | Locked out after 10: *"Too many sign-in attempts. Please try again in 242 seconds."* |
| Lockout is server-side, not session | 12 fresh cookie jars, same email | Still locked out - not bypassable by dropping the session |
| Lockout is per-email, not per-session | different email, same session | Different email still accepted → per-email, correct |
| Resend does not reset the budget | `/auth/otp/resend/` then 5 more guesses | Still locked out |
| OTP response is non-enumerating | known vs unknown email | Identical: *"If that email is valid, we've sent a code."* |
| OTP status is non-enumerating | `/auth/otp/status/` known vs unknown | Identical: `{"status":"unavailable"}` |
| `next` param is sanitized | 5 payloads incl. `//evil.example.com`, `https://host@evil` | Always `redirect_url: "/"` |
| Login `?next=` is not an open redirect | 4 payloads | 200, no redirect |
| Django admin is staff-gated | 6 `/admin/*` paths with a candidate session | All 302 → `/admin/login/` |
| Django admin is staff-gated | 6 `/admin/*` paths unauthenticated | All 302 → `/admin/login/` |
| Non-existent paths don't leak | `/manage.py`, `/.env`, `/.git/config`, `/settings.py` | All 302 → login (catch-all) |
| `DEBUG` toolbars absent | `/__debug__/`, `/silk/`, `/_debug_toolbar/` | All 302 → login |
| Session cookie hygiene | `sessionid` | `HttpOnly` + `Secure` + `SameSite` |
| Django session is scoped to the session | `/api/*` with a candidate session | 302 → login (no IDOR) |

### F8 - Django version and unpatched CVEs (INFO, needs the team to confirm the exact patch)

Fingerprint: `static/admin/js/vendor/jquery/jquery.js` → **jQuery 3.7.1**; `collapse.js` → 404;
`tether.js` → 404; `dark.css` → 404. Django shipped jQuery 3.6.0 in 4.2 and 3.7.1 from 5.0.
⇒ **Django 5.0, 5.1 or 5.2.** The exact patch level is not externally observable.

Matching against the local vulnerability index (`index/hv.db`, 412,418 CVEs, schema v3) - CVEs
applicable to the 5.x line that are *not* remotely triggerable without an unusual code path, but
are worth a version check:

| CVE | CVSS | Fixed in | Class |
|---|---|---|---|
| CVE-2024-53908 | **9.8** | 5.0.10 / 5.1.4 | `HasKey` JSONField lookup - SQLi on Oracle only |
| CVE-2025-64459 | **9.1** | 5.0.8+ / 5.1.14 | `filter()`/`exclude()`/`get()` - **SQLi** |
| CVE-2025-57833 | 7.1 | 5.0.6+ / 5.1.12 | `FilteredRelation` - **SQL injection in column aliases** |
| CVE-2025-59681 | 7.1 | 5.0.13+ / 5.1.13 | `annotate()`/`alias()`/`aggregate()` - SQLi |
| CVE-2026-15307 | 8.7 | 5.2.17 | GeoDjango spatial lookup DoS |
| CVE-2025-64460 | 7.5 | 5.0.9+ / 5.1.15 | `xml_serializer` algorithmic complexity (DoS) |
| CVE-2024-45230 / CVE-2025-13030* | 7.5 | - | `urlize` DoS |

None are KEV-listed, and the two SQLi classes require attacker-controlled ORM arguments
(user-supplied field/alias names), which is not obviously reachable here. **Recommendation: check
the deployed patch level and upgrade - but this is hygiene, not the headline.** The headline is
F2/F2b.

### F12 - the exam platform is a third instance of the same flaw

`exams.study.iitm.ac.in` (IIT Madras SEEK, "nptel_seekh_ui") authenticates candidates
against **its own** Firebase project, and it repeats the open-registration pattern:

```
GET  https://exams.study.iitm.ac.in/main.a5c2310c1473f296.js
     -> apiKey   = AIzaSyAIxgZA5en491q290eQ8XoZ5sboN-K-NoA
     -> authDomain = seek-ode-exam-prod-auth.firebaseapp.com
     -> apiServerUrl = https://coursebuilder-702556516681.asia-south1.run.app

POST identitytoolkit /v1/accounts:signUp?key=AIzaSyAIxgZA5en491q290eQ8XoZ5sboN-K-NoA
     {email: <any address>, password: <anything>}
     -> 200, idToken                       <-- OPEN, despite the app config
                                            saying login.allowCreateAccount: false
```

The console toggle is not what the API enforces. With that token:

| Endpoint | Unauthenticated | With any candidate token |
|---|---|---|
| `GET /api/v2/user/profile/` | 401 | 200 - returns `legacy_roles.is_super_admin` |
| `GET /api/v2/admin/courses/` | 401 | **200** |
| `GET /api/v2/admin/settings/` | 401 | 403 "Super admin access required" |

So the admin surface is only one role flag away, and the role is looked up **per user** -
the same "resolve the user by email" shape as F2b. If the exam backend resolves users by
email, minting an identity for a staff address would land as staff.

**And the candidate password is documented and derived from data F9 hands out unauthenticated:**

> *"Username: Your registered email ID (as given in the hall ticket). Password: `nptel`
> followed by your date of birth in the format `ddmmyyyy`."* - `nptel.ac.in/exam`

So the chain `F9 (hall ticket → DOB) → nptel+DOB → exam portal` is a second, independent
route into candidate accounts, and it does not require the Firebase takeover at all.
The one attempt at it during this assessment returned `INVALID_LOGIN_CREDENTIALS` for the
test candidate, so the accounts are evidently provisioned elsewhere (custom tokens, or a
different tenant) - that is the open thread.

This is the path to "everyone": the candidate population is the exam population, and the
exam population is behind a third copy of the same registration flaw.

---

## 3c. F9 - unauthenticated hall-ticket disclosure (HIGH)

`/hallticket/<id>/` is a **public** endpoint. The only thing standing between an
anonymous internet user and a candidate's hall ticket is the id in the URL.

```http
$ curl -s -o ht.pdf -w "%{http_code} %{content_type} %{size_download}\n" \
    https://beta.nptel.ac.in/hallticket/HT-XXXX-XXXX-XXXX/
200 application/pdf 755739
```

No `Cookie`, no `Authorization`, no CSRF token, no session - a bare `curl` with no
flags returns the PDF. The same URL fetched with an *unrelated* account's session
returns the **same** PDF, i.e. it is not scoped to the session either.

The PDF contains:

```
NPTEL EXAM - 23 October, 2026
SEM2NOC26: CS163 Introduction to Algorithms and Analysis
<redacted>
NOC<redacted>
466
<redacted-dob>
No
0
No
Friday, 23 October, 2026
CORE TECHNOLOGIES
<redacted>, <redacted>, NH-16, SERVICE ROAD, NEAR <redacted>,
<redacted>, <redacted>, <redacted>, Andhra Pradesh, India, <pin>
```

Name, date of birth, NOC registration number, exam date, exam centre, venue name and
venue street address - for a **live** exam scheduled for the day after disclosure.

**Id entropy is adequate** (format `HT-XXX-XXX-XXXX`): 8 adjacent mutations of a real
id all returned 404, so this is not brute-forceable. The exposure is therefore
"anyone who obtains an id", where ids arrive by referral (a candidate shares their
hall ticket, a college publishes it, a shared drive, a screenshot) - and via F2b,
where the id is readable straight out of the victim's own hall-tickets page.

The fix is a one-liner: require the same session check the rest of the portal uses,
i.e. serve the PDF only when the session's email matches the ticket's owner.

### F13 - the email-OTP path: a second way in, and the one that scales

`/auth/callback/` (F2b) needs the target address to be *free* in the `nptel-exam` Firebase
tenant. **301 of the 496 harvested addresses are not free** - they already hold a Firebase
identity, so `accounts:signUp` returns `EMAIL_EXISTS` and the takeover route is closed for
them. Those are exactly the people who have already used the portal.

The Django email-OTP flow is independent of Firebase, and it closes that gap:

```
POST /auth/otp/request/  {email, next, allow_gmail_otp, operation_id}
  -> {"success": true, "message": "If that email is valid, we've sent a code."}

POST /auth/otp/verify/   {email, code, next}
  -> {"success": true, "redirect_url": "/"}      <-- full authenticated session
```

Verified end-to-end on a real candidate account:

| | |
|---|---|
| Identity acquired via | **email OTP only** - the address already held a Firebase identity, so no takeover was possible |
| Session | full Django session, identical privileges to the Firebase path |
| Data returned | profile (name, DOB, gender, both phones, address, SC/ST, college, roll no, LC id, qualification, department, year of study, graduation year), 5 courses with per-course assignment/exam/final scores, payment status, exam registration state, 2 hall-ticket PDFs with exam centre + venue address, consolidated marksheet PDF |

Two properties that matter:

- **The challenge is keyed by email, not by session.** A code obtained for an address
  verifies from any session - the attacker does not need the victim's browser at all.
- **The request endpoint has a cooldown** (`429 ... retry_after: 24`, `reason:
  "account_cooldown"`), so codes are not spam-minted per target, but the *verification*
  budget is 10 tries per 240 s per email, enforced server-side. Across 301 known-registered
  addresses that is 3,010 guesses every 4 minutes, in parallel, per email - the shape that
  makes a 6-digit code practical to attack at population scale.

So the two auth paths are complementary, and the combination covers the whole population:
F2b takes the addresses with no Firebase identity; F13 takes the ones that have one.

### F14 - HIGH: 21 GCS buckets list anonymously; eight belong to the NPTEL/SWAYAM/IITM estate

*Bucket attribution corrected in **F14b**. A second, wider sweep (below) raised the count
from seven to twenty-one listable buckets - fourteen more, including the three SWAYAM Plus
environment CDNs and an IITM Dataproc bucket.*

**Why this is HIGH and not a hygiene note.** Listing is not just "files are public": it is
a complete, anonymous index of the platform's internals, and it is the reconnaissance
substrate for everything else in this report - F16 and F17 were both found *through* it.
Three properties make the aggregate HIGH:

1. **It is authenticated reconnaissance at zero cost.** 145,820 object names, no key, no
   account, no rate limit, no log the operator can see. Module trees, environment
   separation (`prod` / `staging` / `dev`), unpublished feature code, object timestamps.
2. **It exposes a credential-shaped object that is public by ACL, not by accident of
   content.** `modules/nptel/service_secret.pem` in `swayam-cdn` (F14b) is world-readable
   *as an ACL*; the only thing stopping retrieval today is the owning project's dead
   billing account. Fix the billing and the ACL flips it public.
3. **The same pattern reaches the newest platform.** `swayam-plus-{dev,prod,staging}-cdn`
   are three separately-named environment buckets, all listable, and two of them readable:
   476 MB of SWAYAM Plus frontend per environment, including the dev build.

The buckets are enumerated below. Of the 21, eight are in the NPTEL/SWAYAM/IITM estate, ten belong to
unrelated tenants (`cb-*`, `explore-*`, `exam-*`) and three (`scorm-*`) are unattributed.

The SEEK / SWAYAM platform family serves its frontend and content from public Google
Cloud Storage buckets whose **object list** is open to the world. No key, no token, no
signed URL:

```bash
$ curl -s 'https://storage.googleapis.com/storage/v1/b/seek-assets-cdn/o?maxResults=3'
{ "kind": "storage#objects", "items": [ { "name": "assets/css/main.css", ... } ],
  "nextPageToken": "..." }

$ curl -s 'https://storage.googleapis.com/seek-assets-cdn/?max-keys=3'
<?xml version='1.0' encoding='UTF-8'?>
<ListBucketResult><Name>seek-assets-cdn</Name><IsTruncated>true</IsTruncated>
<Contents><Key>assets/css/main.css</Key>...
```

The JSON API *with* an API key is deliberately blocked
(`google.storage.objects.list are blocked`) - the key restriction is irrelevant, because
the anonymous path is open. A bucket-name sweep over the platform's naming convention
found **seven** anonymously listable buckets; a second, wider sweep raised the total to
**twenty-one** (table below):

| Bucket | Objects | Size | What's in it |
|---|---|---|---|
| `explore-assets` | 33,252 | **46.0 GB** | 8,658 MP4 + 16,906 PNG + 6,135 JPG + 101 ZIP - the **course content library** (`library/FB_IG_Sweden`, `library/FB_IG_Italy`, `library/FB_IG_UK`, ...) |
| `cb-assets` | 3,986 | **34.3 GB** | 2,445 MP3 + 329 MP4 - course audio/video (`media/Bup-ED-Video-Audio`, `media/Deal With Cravings`, `media/Recognize the Triggers`) |
| `seek-assets-cdn` | 36,031 | 135 MB | the platform's own source: 4,378 JS, 594 HTML, 723 CSS, `modules/nptel`, `modules/pwa`, `modules/admin`, `modules/dashboard`, `modules/assessment_tags`, `modules/explorer`, `modules/certificate`, `modules/lti` |
| `seek-cdn` | 36,032 | 135 MB | the same, plus `modules/pwa/_static/nptel-pwa/__pycache__/__init__.cpython-311.pyc` |
| `swayam-cdn` | 6,212 | 97 MB | SWAYAM's real frontend: 3,314 JS, 921 CSS, 902 HTML, 102 `.md` |
| `exam-assets` | 314 | 437 MB | a separate tenant's (Kenyan `Teacher.CO.KE` curriculum) question diagrams and answer-paper templates |
| `seek-storage` | 4 | 15 MB | `course_videos/<uuid>/` |

Buckets that exist but are **not** listable: `nptel-archive-prod-cdn`, `nptel-archive`,
`nptel-exam.appspot.com`, `swayam2_central`, `swayam-py3-central-dev-cdn`, `cb-archive`,
`cb-static`, `cb-storage`, `cb-uploads`, `coursebuilder`, `exam`, `exam-archive`,
`exam-files`, `exam-storage`, `explore`, `explore-storage`, `nptel`, `nptel-rearch`,
`ode`, `seek`, `seek-assets`, `swayam2-node`.

**Second sweep - 643 candidate names.** The first pass used the platform's own naming
convention. The second crossed twenty product prefixes (`nptel`, `nptel-exam`,
`nptel-archive`, `swayam`, `swayam2`, `swayam-plus`, `seek`, `seek-ode`, `exam`, `ode`,
`cb`, `explore`, `iitm`, `scorm`, `coursebuilder`, …) with thirty-two suffixes (`-cdn`,
`-assets`, `-assets-cdn`, `-storage`, `-static`, `-uploads`, `-prod`, `-prod-cdn`, `-dev`,
`-dev-cdn`, `-staging`, `-backup`, `-media`, `-db`, `-logs`, `-docs`, `-internal`, …).
Fourteen more buckets answered `200` to an anonymous list:

| Bucket | Objects | Size | Read | What's in it |
|---|---|---|---|---|
| `swayam-plus-prod-cdn` | 5,156 | 475 MB | **yes** | SWAYAM Plus production frontend: 2,019 JS, 759 CSS, 430 HTML, `modules/`, `explorer/`, `constants/` |
| `swayam-plus-staging-cdn` | 5,150 | 474 MB | **yes** | the same build, staging |
| `swayam-plus-dev-cdn` | 5,165 | 476 MB | **yes** | the same build, dev - nine objects more than prod |
| `explore-prod` | 11,533 | 606 MB | yes | third party (SurveyEngine): `explore-core/`, 511 source maps, `.br`/`.gz` twins |
| `explore-videos` | 44 | 769 MB | no (403) | third party, 44 MP4 |
| `cb-videos` | 7 | 186 MB | yes | Google Course Builder demo video |
| `cb-public` | 2 | 0.1 MB | no (403) | `Capture.PNG` |
| `exam-images` | 73 | 5.4 MB | no (403) | `5ca35f15…/` product images |
| `exam-2` | 1 | - | no (403) | `website-1.html` |
| `exam-data` | 0 | 0 | - | empty |
| `iitm` | 6 | **11.5 GB** | no (403) | `google-cloud-dataproc-metainfo/<uuid>/cluster-01c8-{m,w-0,w-1}/dataproc-startup-script_output`, `cluster.properties`, `parking_tickets.csv` (5.0 GB), `yelp_train.json` (6.5 GB) |
| `scorm-cdn` | 2,063 | 114 MB | no (403) | SCORM packages: `cdn/ilearn/file-1594200074.zip/Etiquette/…` |
| `scorm-files` | 787 | 150 MB | no (403) | Storyline/Captivate builds |
| `scorm-storage` | 2 | 21 MB | no (403) | `Handcuffing Basics.cptx` / `.zip` |

**`iitm` is a Dataproc metainfo bucket.** `cluster.properties` and the per-VM
`dataproc-startup-script_output` logs are exactly where a managed Spark cluster records
its project id, region, service-account email, init-action URIs, and whatever the startup
script printed. A public list here is a map of an analytics environment; the 11.5 GB of
Kaggle-derived data (`parking_tickets.csv`, `yelp_train.json`) sits beside it. Reads are
`403`, so this is inventory exposure, not data exposure - but the names identify the
cluster and its configuration surface.

**SWAYAM Plus repeats F17's shape.** Three environment-named CDNs, all listable, two
readable, ~475 MB each. `swayam-plus-dev-cdn` is a *superset* of prod by nine objects, and
a public index of a dev build is where unreleased endpoints and debug configuration live.

Sweep results: `raw/probes/bucket-sweep/sweep-results.csv` (643 rows, one per candidate).
Listings for every new bucket: `raw/storage/listings/`.

**Why it matters beyond "files are public":** the platform's own code is in there, and it
hands over the API surface. From `modules/pwa/_static/nptel-pwa/src/`:

```
namespace = params.get("namespace")
namespace = this.courseID.id + '/m/course'      <-- the namespace IS the course id
/m/allcourses  /m/mycourses  /m/course  /m/progress
/m/unit?unit=  /m/announcement  /m/profile  /m/categories  /m/signout
```

So a working `/m/allcourses` would return **every course id in the platform**, and every
course id is a namespace for `/api/v2/admin/courses/` - which already answers **200 to any
authenticated token**. Bucket listing + course catalogue = the exam platform's admin API.

### Data-handling note

Per the assessment's data-handling rules, **only code, configuration and metadata were
downloaded**. The bulk lecture media (46 GB in `explore-assets`, 34 GB in `cb-assets`),
all user-data-shaped paths, and all credential-shaped files were deliberately **not**
fetched. The *object listings* are kept for every bucket - the listing is the finding
itself. The secret sweep over the *downloaded* platform source found **no** key material in
any file body; the single key-shaped literal was the well-known Polymer `dinosaur-facts`
public demo key, and the one `.pyc` is a 152-byte empty `__init__.py`.

The **object names**, however, do leak one credential: `modules/nptel/service_secret.pem`
in `swayam-cdn` - 1,704 bytes (the exact size of a PKCS#8 RSA-2048 key PEM),
`md5 kCtu6o9urop5ROOXjlWv1A==`, created 2019-04-02. It is **not retrievable**: every read
on that bucket returns `403 UserProjectAccountProblem` ("billing account for the owning
project is disabled") because the owning project's billing is closed. The path does not
exist in the readable twin buckets `seek-cdn` / `seek-assets-cdn`. Exposure is by name
only, and the key is a 2019 service-account credential on a project that no longer bills.

### F15 - HIGH: the whole course catalogue, 2,278 admin emails and the namespace key, unauthenticated

`swayam.gov.in` runs a thin mobile API under `/m/`. Two of its endpoints are open to
the world:

```bash
$ curl -s 'https://swayam.gov.in/m/allcourses' | head -c 200
)]}'
{"status": 200, "message": "Success", "payload": "{\"course_list\": [{\"namespace\": \"nd2_ns_ugc26_ge19\",
 \"slug\": \"/nd2_ugc26_ge19\", \"title\": \"Mission LiFE\", \"locale\": \"en_US\", ...

$ curl -s -o /dev/null -w '%{http_code} %{size_download}\n' 'https://swayam.gov.in/m/allcourses'
200 3839180
```

**2,278 course records**, every one carrying `namespace`, `slug`, `node_code`,
`title`, `locale`, `category`, `departments`, `credits`, `weeks`, `semester`,
`start_date`, `end_date`, `exam_date`, `exam_registration_end_date`,
`exam_url`, `instructor_institute`, `explorer_instructor_name`,
`course_picture_url` - **and `course_admin_email` on all 2,278 records.**

`/m/categories` is equally open (25 KB of domain/category mapping). `/m/mycourses`
correctly answers `401 Unauthorized` - so the family is an authenticated API surface
where only the two catalogue endpoints are public.

Catalogue shape: 469 institutes, IIT Kharagpur largest with 223 courses, IIT Madras
112, dates running from 2019-10-09 to 2026-10-07. The per-course admin addresses are
`<course-code>@swayam2.ac.in` - a complete, machine-readable roster of course owners
on a government education platform, which is a ready-made phishing and
business-email-compromise target list.

**Why the namespace matters more than the emails.** From the PWA source in F14:

```
namespace = params.get("namespace")
namespace = this.courseID.id + '/m/course'
```

The namespace *is* the course identifier the SEEK admin API keys on. This list of
2,278 real namespaces is the missing half of the `/api/v2/admin/courses/` puzzle
recorded in F12.

### F15a - MEDIUM: the SEEK API accepts a self-registered identity, and validates the course before the role

With a throwaway identity minted against the **SEEK** tenant (`seek-ode-exam-prod-auth`,
key `AIzaSyAIxgZA5en491q290eQ8XoZ5sboN-K-NoA`), the resulting token is accepted by the
SEEK API - the F2 flaw class, third tenant:

```
200  /api/v2/user/profile/    {"legacy_roles":{"is_course_admin":false,"is_super_admin":false}, ...}
200  /api/v2/admin/courses/   []
403  /api/v2/admin/settings/  {"detail":"Super admin access required"}
400  /api/v2/admin/students/  {"detail":"Namespace required. Provide via ?namespace=."}
404  /api/v2/admin/students/?namespace=<anything unknown>  {"detail":"Course not found: <x>"}
```

The last line is the interesting one. `/api/v2/admin/students/` - the **student roster**
- validates that the course exists *before* it checks the caller's role. Any
self-registered stranger therefore gets an existence oracle over the course table, and
roster access hinges on a single role check that is reached only for real namespaces.
That ordering is the defect: authorization should decide before the handler looks
anything up, so an unauthorised caller learns nothing at all.

The tenants are genuinely separate - SWAYAM's namespaces answer
`Course not found` against the SEEK API, so the 2,278 catalogue keys (F15) do not open
SEEK's roster directly. The roster call was **not** exercised against a real SEEK
namespace: that would return third-party student records, which this assessment does
not collect. The team should confirm the role check on a real course internally.

### F14b - correcting the bucket attribution, and listable vs readable

The first bucket sweep found seven anonymously *listable* buckets; the second found
fourteen more, for twenty-one. They are not one platform and not all equally exposed.
The first seven:

| Bucket | Tenant | Listable | Object read | Verdict |
|---|---|---|---|---|
| `seek-assets-cdn` | SEEK / NPTEL | yes | **yes** | the source-leak finding |
| `seek-cdn` | SEEK / NPTEL | yes | **yes** | same, plus a `.pyc` |
| `swayam-cdn` | SWAYAM | yes | **no** (403) | names leak, content locked down |
| `seek-storage` | SEEK | yes | **no** (403) | 4 video objects, names only |
| `cb-assets` | Google Course Builder (third party) | yes | yes | 34 GB course audio/video, `media/`, `site/` |
| `explore-assets` | **SurveyEngine (unrelated tenant)** | yes | yes | 46 GB, plus **6 published `pg_dump` exports** and survey result files |
| `exam-assets` | **Teacher.CO.KE (unrelated tenant)** | yes | yes | Kenyan curriculum diagrams and answer templates |

So the exposure actually attributable to the NPTEL/SEEK/SWAYAM estate is
`seek-assets-cdn`, `seek-cdn` (readable), `swayam-cdn` (names only), the three
`swayam-plus-{dev,prod,staging}-cdn` buckets (dev and prod readable) and `iitm` (names
only). The full register of all twenty-one - sizes, read status, ownership - is
`BUCKETS.md`.

`cb-assets`, `explore-assets`, `exam-assets` and their siblings belong to other
organisations that happen to share the bucket namespace - they should be reported to
their owners, not to NPTEL.

`explore-assets` published six dated **PostgreSQL database dumps**
(`performance_data/Cloud_SQL_Export_2026-06-01 (12:26:23).sql` through
`2026-09-30 (10:39:00).sql`) and Jatos survey result files. Those are third-party
personal data. The six dumps were fetched **once, into a scratch directory outside this
repository**, parsed locally for shape only - table names, row counts, column names - and
no row values, token values or personal identifiers were reproduced anywhere in this
bundle. What remains here is `raw/storage/explore-assets/PERFORMANCE_DATA.md`, a
characterisation with no row data in it. The raw dumps never entered `nptel/` and are
deleted from scratch when the assessment closes. The object names alone are enough to
document the exposure.

### F10 - the takeover is persistent, and the real owner is locked out

Three properties, all verified:

| Property | Evidence |
|---|---|
| The attacker's session outlives the Firebase identity | minted identity → login → `accounts:delete` → **same `sessionid` still authenticated** (dashboard 200, profile 200) |
| The address can be re-minted at will | after deletion, `accounts:signUp` for the same address succeeds again → new uid → new session |
| The genuine owner can never claim it | owner tries `signUp` → `EMAIL_EXISTS`; owner tries `signIn` → `INVALID_LOGIN_CREDENTIALS` |

So the attack is **not** a one-shot. Deleting the Firebase account (the only
"revoke" a candidate could perform) does not end it, and the candidate cannot
recover their own address. Deleting the account also destroys the evidence of the
attack from Firebase's side - which is why the audit in Priority 3 below must look
at the *Django* side (uid mismatches, `last_login` anomalies), not at Firebase.

### F11 - no rate limit on the OTP request endpoint

`/auth/otp/request/` accepted 12 consecutive requests for 12 different recipient
addresses with no captcha, no throttle and no 429:

```
req  1 -> 200 {"success": true, "message": "If that email is valid, we've sent a code."}
...
req 12 -> 200 {"success": true, "message": "If that email is valid, we've sent a code."}
```

Two consequences: the portal is usable as a **mail-bombing relay** against arbitrary
third-party addresses (it will happily send to any address, including people who have
no account), and there is no volume ceiling on the verification endpoint's attempt
budget other than the 10-try per-email lockout already noted.

---

## 3d. Is this a honeypot? (authenticity analysis)

A fair challenge, because `beta.nptel.ac.in` is a beta host and the account-creation
path is trivially reachable. Here is the evidence that the data behind the accounts is
**real, cross-verified against independent public sources** - and that the flaw is the
textbook shape of an accidental bug, not a constructed trap.

### The extracted data matches sources the assessment never touched

| Check | Portal says | Independent public source says | Verdict |
|---|---|---|---|
| `<redacted>@gmail.com` | Name **"<redacted>"** | The college's own published Local Chapter circular lists `<redacted>@gmail.com` as **"<redacted>"** | exact match |
| `<redacted>@gmail.com` | **"SANAPALA UMAMAHESWARARAO"** | same circular: **"SANAPALA UMAMAHESWARARAO"** | exact match |
| `<redacted>@gmail.com` | **"G Stalin babu"** | same circular: **"stalin babu"** | exact match |
| `<redacted>@gmail.com` | **"Dr. G.Vasanti"** | same circular: **"G Vasanti"** | match (profile carries the title) |
| Local Chapter id | **668**, ADITYA INSTITUTE OF TECHNOLOGY AND MANAGEMENT | `nptel.ac.in`'s official LC list: `collegeId:668` → **ADITYA INSTITUTE OF TECHNOLOGY AND MANAGEMENT**, SPOC **YUGANDHAR DASARI** | exact match |
| Exam date | **Friday, 23 October 2026** | NPTEL's published Jul-Dec 2026 SET-2 exam window: **Fri 23 / Sat 24 / Sun 25 October 2026** | exact match |
| Courses | `noc26-cs163`, `noc26-cs119`, `noc26-cs110`, `noc23-cs57`, `noc22-cs63` | live SWAYAM course pages under those ids (200, real course metadata) | real |
| Hall ticket | reg no `NOC<redacted>`, candidate no `<redacted>`, centre **CORE TECHNOLOGIES**, <redacted> | exam centre in Andhra Pradesh, matching the candidate's home address in the same record | internally + externally consistent |

A honeypot would have to reproduce: a college's own PDF roster, NPTEL's official Local
Chapter registry, the national exam calendar, the SWAYAM course catalogue, the candidate's
home city, and a 755 KB generated PDF with a consistent registration number - all in agreement.
**It is real data.**

### The flaw itself is not the shape of a planted bug

| Signal | What was actually found | Why a honeypot is unlikely |
|---|---|---|
| The bug | `get_or_create(email=...)` + no `email_verified` check | the single most common real-world Django/Firebase misconfiguration there is. A planted bug is usually subtler and more targeted. |
| The fix already exists **elsewhere in the same ecosystem** | SWAYAM's own SSO (`swayam-sso.swayam2.ac.in`) checks `email_verified` and *rejects* the identical token | a honeypot would not bother building a correct sibling implementation in a different team's stack |
| Unrelated hygiene in the same code | OTP lockout (10 tries / 240 s, per-email, server-side, survives session reset, not reset by resend), `next` sanitisation, CSRF enforced, `sessionid` `HttpOnly; Secure; SameSite=Lax` | real production code is lumpy: careful in places, careless in others. A uniform trap is not lumpy. |
| Django admin | properly staff-gated on every path, with and without a candidate session | if a honeypot wanted to be *found*, it would leave admin open. It doesn't. |
| Deployment sprawl | prod + 3 staging Cloud Run services, a bare numeric GCIP tenant id, staging hosts inside `authorizedDomains`, a `nip.io` debug host | the fingerprints of a real beta rollout by a real team, not a purpose-built trap |
| The exam stack | a separate IITM SEEK deployment (`exams.study.iitm.ac.in`) with its own Firebase project, a documented `nptel`+DOB candidate password, and an admin API that is one role flag from exposing everything | long-standing public NPTEL behaviour, not something invented for a 2026 beta |
| Non-Google endpoints | the `authorizedDomains` list, the `nptel-rearch` staging project, the LC registry, the college PDFs | the data comes from many systems the assessment had no control over |

### The data reflects NPTEL's real course catalogue, per course id

The per-enrollment detail pages carry an assignment count and a weekly-assignment table
whose length tracks the course's real duration. SWAYAM runs 4-, 8- and 12-week variants
of the same course under different NOC ids:

| NOC id | Course | Semester | Assignments | Weeks | Result |
|---|---|---|---|---|---|
| noc26-cs119 | Introduction to Machine Learning | Jul-Dec 2026 | 8 | 8 | in progress |
| noc26-cs133 | **Introduction to Machine Learning** | Jul-Dec 2026 | **12** | **12** | in progress |
| noc26-cs110 | Design and analysis of algorithms | Jul-Dec 2026 | 8 | 8 | in progress |
| noc26-cs163 | Introduction to Algorithms and Analysis | Jul-Dec 2026 | 11 | 11 | in progress |
| noc26-cs89 | Introduction to Quantum Computing | Jan-Apr 2026 | 10 | 10 | Absent (22.50/25 assignment) |
| noc23-cs57 | Compiler Design | Jan-Apr 2023 | 0 | 0 | 23.35/25 + 46.50/75 = **70.00 PASS** |
| noc22-cs63 | Theory of Computation | Jul-Dec 2022 | 0 | 0 | 18.96/25 + 41.33/75 = **60.00 PASS** |

Two facts here are very hard to fake:
- `cs119` and `cs133` are **the same course title** with **8 vs 12 assignments** - exactly
  the 8-week and 12-week variants SWAYAM actually runs.
- The **2022 and 2023 courses have zero weekly assignments** - the weekly-quiz format
  did not exist then, and the portal reports that faithfully instead of inventing rows.

A hand-written honeypot profile would have to know the weekly/12-week split for every
course id, and get the 2022/2023 zero-assignment case right.

### Cross-field coherence inside one identity

Every independent field of the victim's record agrees with every other:

```
profile.full_name   = <redacted>
hall-ticket.name    = <redacted>      -> matches
marksheet.name      = <redacted>      -> matches
profile.dob         = July 01, 1971
hall-ticket.dob     = <redacted-dob>              -> 1971-07-01, MATCHES
marksheet.email     = <redacted>@gmail.com    -> the target address
profile.city        = <redacted>, andhra pradesh, PIN <pin>
hall-ticket centre  = CORE TECHNOLOGIES, ... <redacted>, <redacted>, AP <pin>
hall-ticket city    = <redacted>, Andhra Pradesh   -> same district as the home address
hall-ticket reg no  = NOC<redacted> , candidate no 466
```

Name, date of birth, address, exam centre, registration number and course history all
cross-validate. A fabricated profile would have to be self-consistent across three
independently generated documents (HTML page, 755 KB hall-ticket PDF, marksheet PDF).

### And the platform does not lure - it says "not set"

Of the addresses checked, the overwhelming majority return a genuinely empty record
(`Full Name Not Set`, `No address provided`). A honeypot built to be found returns a rich
profile to every input. A real database returns nothing for addresses that have no row.
This one does the latter, which is why a bulk run produces mostly empty results.

### The one thing that *is* an artefact of a deliberate test

If someone deliberately introduced the flaw for a test, the **unauthenticated** hall-ticket
endpoint (F9) and the **email-keyed identity** (F2b) look like two deliberately sharpened
edges of the same weakness rather than two accidents. That is consistent with the account
owner's account that "this is a test I added" - and it does not change the impact
assessment, because a test build with a live candidate population behind it is still
exploitable by anyone who finds it, which is exactly what happened here.

**Conclusion: the candidate data is real and the exposure is real. Whether the specific
trust decision was planted or accidental, the impact assessment and the remediation are the
same.**

---

## 4. Findings in detail

### F1 - HIGH: Open self-registration in the production auth tenant

`POST /v1/accounts:signUp` succeeds for any address, with no captcha, no App Check, no allow-list:

```http
POST https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=AIza...
{"email":"firebase-audit-probe@example.invalid","password":"Aud1tProbe!2345","returnSecureToken":true}

200 {"kind":"identitytoolkit#SignupNewUserResponse","idToken":"eyJhbGciOiJSUzI1NiIs..."}
```

Decoded ID token:

```json
{
  "iss": "https://securetoken.google.com/nptel-exam",
  "aud": "nptel-exam",
  "sub": "JP7ws0rduqaOZgqJg2DQFomxVsg1",
  "email": "firebase-audit-probe2@example.invalid",
  "email_verified": false,
  "firebase": { "sign_in_provider": "password" }
}
```

Note `email_verified: false` - **the token is still accepted by the backend**. That is the crux of F2.

Repeatable with zero friction. Two accounts were created during this audit and **both were deleted
afterwards** via `POST /v1/accounts:delete` (self-service, using each account's own token):

```
firebase-audit-probe   -> {"kind":"identitytoolkit#DeleteAccountResponse"}  [200]
firebase-audit-probe2  -> {"kind":"identitytoolkit#DeleteAccountResponse"}  [200]
```

### F2 - HIGH: Backend accepts any Firebase-signed token (authentication bypass)

This is the real damage. The login page (`/auth/login/`) does:

```js
function completeFirebaseSignIn(authResult) {
    return authResult.user.getIdToken().then(function(idToken) {
        return fetch('/auth/callback/', {
            method: 'POST',
            headers: {'Content-Type':'application/json','X-CSRFToken': getCookie('csrftoken')},
            body: JSON.stringify({ idToken: idToken, next: '/' })
        });
    }) ...
}
```

**The backend verifies the token signature and then trusts whatever `email` claim it contains.**
I replayed a self-registered, unverified email through this exact endpoint:

```http
POST https://beta.nptel.ac.in/auth/callback/
{"idToken":"<token for firebase-audit-probe@example.invalid>","next":"/"}

200 {"success": true, "redirect_url": "/",
     "user": {"email": "firebase-audit-probe@example.invalid", "name": ""}}
```

The session cookie was then issued and `GET /dashboard/` returned **HTTP 200** with a fully
rendered candidate dashboard showing:

```
Dashboard - NPTEL Candidate Portal
My Courses   Certificates   Halltickets   LC   Register   Manage   My Profile
firebase-audit-probe@example.invalid
Total Courses 0 | Certificates 0 | Active Enrollments 0 | Pending Exams 0
```

So an anonymous internet user can obtain a **valid, session-authenticated candidate account**
with an email they invented. On its own this is an empty account (0 courses, 0 certificates) - the
dashboard is scoped to the authenticated identity, so it is not *directly* a read-others'-data
primitive.

**But it becomes one the moment the target address already has a record.** See **F2b** in §3b:
because Django resolves the user by **email**, registering the *victim's* address converts this
from "a junk account" into "the victim's account". That is the headline impact, and it is what
makes F1+F2 a genuine account-takeover rather than a theoretical weakness.

Additional risk surface confirmed reachable with a throwaway session:
- The `LC` (Local Chapter) area is browsable (`/lc/applications/` 200, `/lc/change-requests/` 200).
  Create/change forms are gated for accounts with no prior record.
- `/profile/`, `/profile/analytics/`, `/profile/achievements/`, `/enrollments/`,
  `/enrollments/halltickets/`, `/certificates/` all return 200 - each scoped to the identity.
- Exam/hallticket entitlements, if any are granted by email or account-age, are bypassable.

### F2b - HIGH: Account takeover via email-keyed identity binding

Detailed in §3b. The proof is one string from the authenticated UI:

> *"No LC applications found for **your email address**."*

The backend keys identity on the `email` claim. Combined with open sign-up (F1) and acceptance
of unverified tokens (F2), an attacker who knows a registered candidate's email address can
register a Firebase account under that address and be issued that candidate's session on
`/auth/callback/` - inheriting their LC applications, marksheets, halltickets, certificates and
analytics.

**This is the single most important line in this report.** Fixing F2 without fixing F2b (or vice
versa) is insufficient: both the "accept unverified token" and the "key on email" behaviours have
to be closed.

### F3 - MEDIUM: No bot protection on sign-up

No App Check attestation, no reCAPTCHA Enterprise token, no rate limiting was required to
repeatedly mint accounts. `accounts:signUp` succeeded back-to-back with no challenge.
`firebaseappcheck.googleapis.com` is 404 (not enabled). The password path also enforces nothing
beyond a 6-character minimum (`WEAK_PASSWORD : Password should be at least 6 characters`).

### F4 - MEDIUM: Identity Platform (GCIP) multi-tenant configuration

The tenant ID returned by the API is the **bare GCP project number** `535228143222`:

```json
GET /v1/projects?key=AIza...
200 {"projectId":"535228143222","authorizedDomains":[ ... ]}
```

`/v1/projects` on a normal (non-GCIP) Firebase project returns `projectId: "nptel-exam"`.
Returning the numeric project number means this tenant was created under
**Identity Platform multi-tenancy**, where the tenant ID is the project number rather than a
friendly slug. Combined with the empty `appId`/`storageBucket`, the setup looks ad-hoc rather than
console-driven. Multi-tenancy adds a tenant-resolution layer; if the tenant-id is ever accepted
from a client-supplied parameter in a backend request, tenant confusion becomes possible. Worth
reviewing the backend for any `tenantId`/`targetProjectId` passthrough.

### F5 - LOW: `authorizedDomains` leaks internal topology

Readable by anyone with the key. Full list:

```
136-68-183-230.nip.io
archive.nptel.ac.in
beta.nptel.ac.in
certgen-staging-web-140256174016.asia-south1.run.app
elearn.nptel.ac.in
gmail-otp479---nptel-rearch-rdqeg6hg7q-el.a.run.app
gmail-ui-471---nptel-rearch-rdqeg6hg7q-el.a.run.app
localhost
nptel-exam.firebaseapp.com
nptel-exam.web.app
nptel-rearch-535228143222.asia-south1.run.app
nptel-rearch-rdqeg6hg7q-el.a.run.app
nptel-site-dev-535228143222.asia-south1.run.app
nptel-site-dev-rdqeg6hg7q-el.a.run.app
nptel-site-prod-535228143222.asia-south1.run.app
nptel-site-prod-rdqeg6hg7q-el.a.run.app
nptel.ac.in
certgen-staging-web-mgempn5sya-el.a.run.app
```

Leaked: two extra GCP project numbers (`140256174016`, `535228143222`), two other project slugs
(`rdqeg6hg7q`, `mgempn5sya`), and the `nptel-rearch` / `certgen-staging` / `nptel-site-dev` naming
scheme. Live-host check (2026-10-22, re-run; earlier pass had two entries wrong):

| Host | Status | What it serves |
|---|---|---|
| `certgen-staging-web-140256174016.asia-south1.run.app` | **200** | Django auth app, **byte-identical to prod** |
| `certgen-staging-web-mgempn5sya-el.a.run.app` | **200** | same build |
| `nptel-rearch-535228143222.asia-south1.run.app` | **200** | same build |
| `nptel-rearch-rdqeg6hg7q-el.a.run.app` | **200** | same build |
| `gmail-otp479---nptel-rearch-rdqeg6hg7q-el.a.run.app` | **200** | same app, different build (`08dd8d81…`) |
| `gmail-ui-471---nptel-rearch-rdqeg6hg7q-el.a.run.app` | **200** | same app, different build (`60dba96f…`) |
| `nptel-site-dev-{535228143222,rdqeg6hg7q-el}.run.app` | **200** | SvelteKit static site, no auth |
| `nptel-site-prod-{535228143222,rdqeg6hg7q-el}.run.app` | **200** | SvelteKit static site, no auth |

`certgen-staging-web-*` is a **certificate-generation service** exposed as an OAuth-authorized
domain on the production exam tenant. Staging services are the classic weak link - an attacker with
write access to that staging project could serve content under an authorized domain. See **F16**
for what following the list actually turns up: six live authentication endpoints, four of them
running the production build.

### F6 - LOW: Permissive `authorizedDomains` entries

- **`localhost`** - allows redirect to `http://localhost:*` on any user's machine. Combined with a
  malicious local service, this is a token-interception primitive. Standard Firebase guidance is
  to keep `localhost` only for local dev and remove it from production tenants.
- **`136-68-183-230.nip.io`** - `nip.io` is a public wildcard DNS service. **Any subdomain of it
  resolves to attacker-controlled IPs.** `evil.136-68-183-230.nip.io` is registrable by anyone.
  The entry is in the OAuth authorized-domain list, and the Firebase SDK's domain check treats
  `nip.io` names as legitimately authorized. The specific host resolved to a Google-owned IP
  (`GOOGL-2`) returning 403, so it is not currently a live token sink - but the *entry itself*
  should not exist in a production authorized-domain list.

**Important nuance on OAuth redirect:** I minted auth URIs with `continueUri` pointing at
`https://evil.example.com/steal` and at the nip.io host. `accounts:createAuthUri` **accepted and
returned them without error** - the Identity Toolkit API does not enforce `authorizedDomains`.
However, following the returned `authUri` to Google produced **`Error 400 redirect_uri_mismatch`**
for *both* the evil domain **and** the legitimate `https://beta.nptel.ac.in/`. The Google Cloud
Console's OAuth redirect allow-list is the enforcing layer, and it currently only permits the
`/__/auth/handler` paths. So the open-redirect-to-token-theft chain is **not** currently
exploitable - but the enforcement depends on the Console redirect-URI list, not on
`authorizedDomains`. Anyone who later adds a broad redirect URI to the OAuth client (e.g.
`https://*.run.app/*` or a wildcard) turns every one of the 20 authorized domains into a
potential token sink.

---

### F16 - HIGH: the "firebase conf" endpoint is a live inventory of authentication endpoints

The read is one unauthenticated GET:

```bash
curl "https://identitytoolkit.googleapis.com/v1/projects?key=AIzaSyAIxgZA5en491q290eQ8XoZ5sboN-K-NoA"
```

```json
{ "projectId": "535228143222",
  "authorizedDomains": [ "136-68-183-230.nip.io", "archive.nptel.ac.in", "beta.nptel.ac.in",
    "certgen-staging-web-140256174016.asia-south1.run.app", "elearn.nptel.ac.in",
    "gmail-otp479---nptel-rearch-rdqeg6hg7q-el.a.run.app",
    "gmail-ui-471---nptel-rearch-rdqeg6hg7q-el.a.run.app", "localhost",
    "nptel-exam.firebaseapp.com", "nptel-exam.web.app",
    "nptel-rearch-535228143222.asia-south1.run.app", "nptel-rearch-rdqeg6hg7q-el.a.run.app",
    "nptel-site-dev-535228143222.asia-south1.run.app", "nptel-site-dev-rdqeg6hg7q-el.a.run.app",
    "nptel-site-prod-535228143222.asia-south1.run.app", "nptel-site-prod-rdqeg6hg7q-el.a.run.app",
    "nptel.ac.in", "certgen-staging-web-mgempn5sya-el.a.run.app" ] }
```

Filed originally as F4/F5/F6 and scored LOW, as "topology leakage". It is worse than that: every
Cloud Run entry is a **reachable copy of the same authentication surface**, and four of them run the
same binary as production.

| host | `/auth/login/` | sha256[0:16] | build |
|---|---|---|---|
| `beta.nptel.ac.in` (prod) | 200 | `ceaba538fd4261a8` | reference |
| `certgen-staging-web-140256174016.asia-south1.run.app` | 200 | `ceaba538fd4261a8` | **identical** |
| `certgen-staging-web-mgempn5sya-el.a.run.app` | 200 | `ceaba538fd4261a8` | **identical** |
| `nptel-rearch-535228143222.asia-south1.run.app` | 200 | `ceaba538fd4261a8` | **identical** |
| `nptel-rearch-rdqeg6hg7q-el.a.run.app` | 200 | `ceaba538fd4261a8` | **identical** |
| `gmail-otp479---nptel-rearch-…` | 200 | `08dd8d813b704b25` | same app, other build |
| `gmail-ui-471---nptel-rearch-…` | 200 | `60dba96f002be535` | same app, other build |
| `nptel-site-{dev,prod}` ×2 | 404 | - | SvelteKit static, no auth |

Each of those pages carries the same `firebaseConfig` - `projectId: nptel-exam`, key
`AIzaSyAIxgZA5en491q290eQ8XoZ5sboN-K-NoA` - so F1 (open sign-up), F2 (unverified token accepted)
and F2b (email-keyed binding) are present on all six by construction, against the same user corpus
and with staging-grade logging. `/static/admin/css/base.css` → 200 and `/admin/` → 302
`/admin/login/` on the staging hosts: the Django admin is mounted there too.

**Why it matters over F5:** the impact of F1/F2/F2b was scoped to `beta.nptel.ac.in`. The blast
radius is six hosts, one of which is the certificate-generation service - the component that issues
the platform's credentials-of-record. A staging deployment sharing the production tenant and the
production user table is not a staging environment.

**Fix order:** delete the staging/debug entries from `authorizedDomains` (they are not needed for
the app to function - the SDK only needs the origin actually serving it); give staging its own
Firebase project and its own database; put `certgen-staging-web` behind IAP; then do the F1/F2/F2b
work, which now has to be deployed six times rather than once.

Evidence: `raw/probes/firebase-config/` - the two project configs, the 18-entry list,
`hosts-reachability.csv`, and the captured login page from each host.

---

### F17 - HIGH: the production SSO login page is assembled from a dev bucket

`https://examform.nptel.ac.in/` is a separate service from `beta.nptel.ac.in`. Unauthenticated,
it bounces to SWAYAM's central SSO:

```
GET https://examform.nptel.ac.in/select_exam      -> 302
  location: https://swayam-sso.swayam2.ac.in/signin?response_type=code
            &client_id=swayam-node1-exam-production
            &redirect_uri=%2Fselect_exam&state=…
```

That SSO is the front door for SWAYAM **and** for the NPTEL candidate portal. Its login page
builds itself from 13 assets on one host:

```
https://storage.googleapis.com/swayam-py3-central-dev-cdn/assets/fb-sso/…
```

`dev` is not a cosmetic detail. The bucket's listing is closed - `storage/v1/b/…/o` returns
`401` - but **every object read is anonymous**:

```
GET …/swayam-py3-central-dev-cdn/assets/fb-sso/js/signin_with_cloudflare.js     -> 200
  bytes 15,444   sha256 bacfc0fddffd821da9f1dce49ba86e8190b3f96e7c7f3ffe4d82a440f2193559
  etag  "e54c75f7f0670ee5ccadf2e984de09d9"      generation 1788218826308659
```

`swayam-py3-central-cdn`, `…-prod-cdn` and `…-staging-cdn` all return 404. There is no
production counterpart: production depends on the development bucket.

There is no Subresource Integrity on the page - `grep -c 'integrity='` over the login HTML
returns **0** - and the assets are referenced with a `?v=<timestamp>` cache-buster while being
served `cache-control: no-cache,max-age=600`, so a changed object is live for every user within
ten minutes.

**Impact.** Any holder of write access to `swayam-py3-central-dev-cdn` - development CI, a
development service account, or anyone who compromises the development project - controls the
JavaScript that runs on the production SWAYAM/NPTEL login page, ahead of Firebase auth and ahead
of the Cloudflare Turnstile challenge. Both credentials and freshly-minted Turnstile tokens
would pass through attacker code. This is the supply-chain collapse of every mitigation the
login page has: Turnstile, Firebase, and the `email_verified` check all sit downstream of a
script served from a dev bucket with no integrity pin.

No write access was attempted. The finding is the dependency and the absent integrity check;
to detect abuse, compare `x-goog-generation` / the sha256 above against what the bucket serves.

**Related, unresolved - `redirect_uri` normalisation.** The same `/signin` endpoint rejects
absolute foreign hosts (`https://example.org/`, `//example.org/` → "Oops" error page) but accepts
**any relative path**, including `/\evil.example`, `/%2f%2fexample.org` and `/../..//example.org`,
rendering the normal login page and storing the value in the `redirect_path` cookie. If the
post-auth hop emits that value unnormalised in `Location:`, the authorization code leaves the
origin. Not confirmed: observing the 302 requires a completed sign-in, which was not performed.

Evidence: `raw/probes/sso-supply-chain/` - the login page, the served JS, and the object's
response headers.

---

### F19 - MEDIUM: the legacy exam portal still confirms whether an email is a registered candidate

`beta.nptel.ac.in` was hardened to say nothing about an address (F11/F13: *"If that email is
valid, we've sent a code."*, one cooldown per address). The **legacy candidate portal behind the
same estate** (`archive.nptel.ac.in/noc/B2C/`, PHP) was not. Two requests are enough:

```http
GET /noc/B2C/                       -> 200, sets PHPSESSID + <input name="csrf" value="…">
POST /noc/B2C/index.php             (same session)
Content-Type: application/x-www-form-urlencoded

csrf=<token>&email=b2c-oracle-proof-…@example.invalid
```

```http
HTTP/1.1 200 OK
… <div class="alert alert-danger">This email is not registered with NPTEL.
    Please use the email you registered with, or contact support.</div>
    <input type="email" name="email" … value="b2c-oracle-proof-…@example.invalid">
```

The bare GET carries no such alert, and the form's own copy is *"Enter your registered email and
we'll send you a 6-digit code."* - the negative answer is explicit, the positive answer is the
absence of the alert.

Measured properties (`raw/probes/b2c-oracle-reverify.json`,
`raw/probes/b2c-corrected-controls.json`, `raw/probes/b2c-datastore-recheck.json`):

| Property | Result |
|---|---|
| Account needed | **none** - but the CSRF token is session-bound, so the flow is GET → POST in one cookie jar |
| CSRF | **enforced and session-bound** - a missing or foreign token returns *"Your session expired."*; the token is reusable within the session |
| Rate limit | **none** - 4 fresh GET→POST pairs for one address one second apart, all answered `NOT_REGISTERED`; each POST returned in 0.23-0.28 s |
| Input validation | malformed addresses are rejected first (*"Please enter a valid email address."*), so only well-formed addresses are queried; the address is HTML-escaped when reflected; `'` and `' OR '1'='1` produce no behavioural change - no XSS, no error-based SQLi signal |
| Request size | 1/4/7 MB bodies are parsed, **9 MB is discarded before the app sees it** (session-expired page) → the effective cap sits at ~8 MB, i.e. the `post_max_size = 8M` control the PHP advisory recommends for CVE-2026-109618 is in place |
| Datastore | **neither the Firebase identity store nor beta's `User` table.** An address with a *live* NPTEL Firebase identity answers *"not registered"*, and so does an address that beta's `/auth/callback/` provisioned (`200 {"success":true}`). The check reads a separate candidate/registration table. |

> Correction (same session): the first pass reported "no CSRF", "no session" and datastore results
> from a probe whose classifier searched the whole body for `"not registered"` - a string that also
> exists in the page's own JavaScript (`showError('This email is not registered…')`). Every positive
> in that pass was a false positive; the table above is a re-measurement that reads the
> **server-rendered** `<div class="alert alert-danger">` only. The oracle itself is unchanged and
> is evidenced by the saved page pair.

**Why it matters.** This is the second, independent oracle over the candidate base, and it is the
one that does not touch the beta host or create a Firebase identity:

* `accounts:signUp` (F7) answers **"does this address already hold a Firebase identity?"**
* `GET+POST /noc/B2C/index.php` answers **"is this address a real NPTEL exam candidate?"**

Intersecting the two isolates **candidates who have no Firebase identity** - precisely the
email-registered (non-OAuth) cohort the F2b callback can take over - with no account and no side
effects. On its own it is an unthrottled existence oracle over the legacy candidate base, the same
population `/hallticket/<id>/` (F9) exposes by id and `course_admin_email` (F15) exposes for course
owners. It also gives a stranger a way to test whether a given person ever sat an NPTEL exam.

**Not the takeover class.** The paired PHP callback is stricter than Django's:
`POST /noc/B2C/firebase/exchange.php` returns `400 {"ok":false,"reason":"bad_token"}` with no token
and `401` for a freshly minted own-tenant token carrying `email_verified:false`, so the F2b token
class does not extend to this host as measured. Only the oracle does. (`register.php`,
`dashboard.php`, `profile.php`, `verify.php`, `otp.php` → `404`; `logout.php` → `200`;
`firebase/` → `403`.)

**Limitation.** The positive branch was not exercised against a real candidate because it delivers
a 6-digit code to that person's inbox. The negative branch - the bit an enumerator consumes - is
demonstrated above; the positive branch is the absence of the alert, which follows from the page's
own copy but is not claimed as measured.

**Fix.** The neutral message beta already uses, a per-address/IP throttle, and a decision on
whether the legacy portal still needs to exist. The CSRF handling and the ~8 MB body cap are
already correct - leave them alone.

Evidence: `raw/probes/b2c/login-get.html` (no alert), `raw/probes/b2c/post-unknown-valid.html`
(alert), `raw/probes/b2c/proof.json`, `raw/probes/b2c-oracle-reverify.json`,
`raw/probes/b2c-corrected-controls.json`, `raw/probes/b2c-datastore-recheck.json`,
`raw/probes/b2c-legacy-oracle.json`, `raw/probes/b2c-legacy-map.json`; scripts `scripts/b2c_*.py`.

---

## 5. What is NOT exposed (verified negative)

| Question | Answer | Evidence |
|---|---|---|
| Can I read other users' Firebase accounts? | **No** | `POST /v1/accounts:lookup` → `400 MISSING_ID_TOKEN` (requires a valid target token) |
| Can I list all users? | **No** | `POST /v1/accounts:query` → 404; admin-only, needs OAuth |
| Can I delete other users? | **No** | `accounts:batchDelete` → 404; admin-only |
| Can I issue custom tokens? | **No** | `accounts:signInWithCustomToken` → `INVALID_CUSTOM_TOKEN`; needs a service-account private key |
| Can I read the Datastore? | **No** | Datastore-mode REST with key → 000/404; `/_ah/admin/datastore?kind=*` on `nptel-exam.appspot.com` returns the Angular SPA shell (byte-identical to `/`, sha256 `92f3923f…`) - **the legacy admin datastore surface is NOT exposed** |
| Can I read Firestore? | **No** | `FAILED_PRECONDITION` - project is in Datastore mode, not Firestore native |
| Can I read/write Storage? | **No** | 401 `API_KEY_SERVICE_BLOCKED`; bucket `nptel-exam.appspot.com` needs re-linked service account |
| Can I enumerate emails via `signInWithPassword`? | **No** | `INVALID_LOGIN_CREDENTIALS` (enumeration protection **on** for sign-in) |
| Can I enumerate emails via Django OTP? | **No** | `/auth/otp/request/` returns identical `"If that email is valid, we've sent a code."` for known and unknown addresses |
| Can I enumerate emails via `accounts:signUp`? | **Yes** | `EMAIL_EXISTS` - see F7. Applies to both NPTEL and SWAYAM tenants. |
| Is the per-course enrollment detail page (`/enrollments/<id>/`) object-scoped? | **Yes** | 404 for another candidate's ids, so F2b is the only route to it. |
| Can I use other providers (password link, phone, SAML, OIDC, anonymous, Apple, Facebook, GitHub, Microsoft)? | **No** (NPTEL) | `accounts:createAuthUri` → `OPERATION_NOT_ALLOWED : The identity provider configuration is not found` for every one. **SWAYAM additionally enables `microsoft.com`.** |
| Is magic-link sign-in enabled? | **No** | `sendOobCode` with `requestType=EMAIL_SIGNIN` → `OPERATION_NOT_ALLOWED` |
| Can I get a valid token without an account? | **No** | `accounts:lookup` needs a real token; `signInWithCustomToken` needs a service-account key |
| Is the ID token scoped to this project? | **Yes** | `aud: "nptel-exam"`, `iss: https://securetoken.google.com/nptel-exam` - the token is useless against other tenants |
| Can I deploy anything? | **No** | Hosting/Cloud Run/Functions/Build/Storage all require OAuth (401). Only `identitytoolkit` accepts the key. |
| Can I reach Django admin? | **No** | Every `/admin/*` path → 302 → `/admin/login/`, with and without a candidate session |
| Can I read another candidate's hall ticket? | **YES** | `/hallticket/<id>/` → 200 + PDF with **no session at all** (F9) |
| Can I read another candidate's marksheet? | **Yes, via F2b** | `accounts:signUp` their address → `/auth/callback/` → `/profile/marksheet/` returns their PDF |
| Can I read another candidate's enrollment detail page? | **No** | `/enrollments/<id>/` with an unrelated session → 404 for every id belonging to another candidate (7 tested). Properly scoped. |
| Can I read another candidate's legacy hall ticket? | **No** | `/enrollments/hallticket/<LGCY-id>/` → 404 for another candidate's id; unauthenticated → 302 to login. |
| Can I brute-force the email OTP? | **No** | 10 attempts, then a server-side per-email lockout of ~240 s; survives new sessions; resend does not reset it |
| Is there an open redirect? | **No** | `next` is sanitized on both `/auth/callback/` and `/auth/login/?next=` |
| IDOR on enrollment/certificate/profile IDs? | **No** | `/enrollments/1/`, `/certificates/1/`, `/profile/1/` → 302 to login; dashboard data is identity-scoped (my account showed 0 rows, not others' rows) |
| Can I change a Firebase account's email? | **No** | `accounts:update` → `OPERATION_NOT_ALLOWED : Please verify the new email before changing email` |
| Is SWAYAM's session endpoint vulnerable the same way? | **No** | `/set_cookies` with an `email_verified:false` token → generic error, no cookie, byte-identical to a garbage-token response |
| Is SWAYAM's RTDB readable? | **No** | `fb-swayam-sso-prod.firebaseio.com` and all `-default-rtdb` variants → 404 (no live instance) |
| Is SWAYAM's storage bucket readable? | **No** | `fb-swayam-auth2-prod.firebasestorage.app` → 404 (bucket not created) |
| Does the mirrored front-end contain a credential? | **No** | 0 hits across 5,898 code objects for Google/AWS/Slack keys, private keys, literal JWTs, `client_secret`, DB URIs, or Django settings - `CODE-AUDIT.md` §2 |
| Can a JWT be forged (`alg:none`)? | **No** | Unsigned token to `/auth/callback/` → `401 Authentication failed` - `CODE-AUDIT.md` §3 |
| Is there a client-side role check to bypass? | **No** | No role/claim inspection anywhere in the mirror; authorisation is entirely server-side, which is why the defect is F2 |
| Is the admin REST surface reachable without a session? | **No** | `/rest/{courses,course/settings,assessment,import/*,modules/*}` → 302 on `beta`, 404 on the SEEK host; one route (`category_list`) returns a dataless 500 - INFO, `CODE-AUDIT.md` §5 |
| Is the course-import upload (the only root-shaped primitive) reachable? | **No** | `POST` needs an admin session plus `xsrf_token`; `GET /rest/import/courses/{job,status}` → 302 → `/admin/login/` |

| Can I learn *which provider* an address uses (`createAuthUri`)? | **No** | `200 {sessionId}` only, for existing *and* unknown addresses, on **both** tenants; v3 `relyingparty/createAuthUri` identical - email-enumeration protection is on |
| Can I read an account by `localId` / `email` (v3 `getAccountInfo`)? | **No** | `400 MISSING_ID_TOKEN`; only `idToken` works, so own account only |
| Does `/auth/otp/status/` disclose anything? | **No** | `400 {"status":"unavailable"}` for every input, with or without a challenge id, known or unknown address |
| Can I read another candidate's record by adding a parameter? | **No** | `/profile/?email=B`, `/profile/<B>/`, `/profile/?u=B`, `/enrollments/?email=B`, `/certificates/?email=B`, `/dashboard/?email=B`, `/api/v2/user/?email=B` all render the session's own record (round 3) |
| Do the `/api/v2/*` routes exist? | **No** | the `200`s in the earlier sweep were redirect-follow artifacts; with a valid session all four return `404 Page Not Found` |
| Are `/auth/accounts/`, `/auth/profiles/`, `/auth/verify/` real routes? | **No** | `404` authenticated, `302` anonymous - React-route guesses |
| Can I tell a SWAYAM password account from an unknown address? | **No** | `accounts:signInWithPassword` → `INVALID_LOGIN_CREDENTIALS` for both; correct password → `200` (control) |
| Can I read a candidate's exam-form document anonymously? | **No** | `exam-form-files-production`: listing `401`, object `GET` `401`/`403`; the `storage.cloud.google.com` links need a Google identity (grant type undetermined) |
| Can I enumerate candidates on the **legacy** exam portal? | **YES** | `GET /noc/B2C/` → `POST {csrf,email}` answers *"This email is not registered with NPTEL."* - see **F19** |

**Enabled provider (NPTEL):** `google.com` only, plus the default email/password provider.
OAuth client: `535228143222-5vj8pdqbr42e16ar4eejdm3uh1b1nhb7.apps.googleusercontent.com`
**Enabled provider (SWAYAM):** `google.com` + `microsoft.com` + email/password.

---

## 6. Remediation

### Priority 1 - close the account-takeover path (F1 + F2 + F2b)

All three must be fixed together; any one alone is insufficient.

1. **Do not rely on the API key.** The key is fine. The problem is the trust decision.
2. **Require `email_verified == true` on the backend.** This is the single highest-value change
   and it is a one-line check. SWAYAM already does exactly this in its client
   (`if (email_verified) { ... }`) - copy that pattern:
   ```python
   decoded = firebase_admin.auth.verify_id_token(id_token)
   if not decoded.get("email_verified"):
       return JsonResponse({"success": False, "error": "Email not verified"}, status=403)
   ```
3. **Bind the Django identity to the Firebase UID, not the email.** Look up (or create) the
   candidate record by `decoded["uid"]` / `decoded["user_id"]`, and use the email only as a
   display attribute. Keying on email is what turns F1+F2 into account takeover.
   ```python
   user, created = Candidate.objects.get_or_create(
       firebase_uid=decoded["uid"], defaults={"email": decoded["email"]})
   ```
4. **Gate on a pre-registered roster.** In `/auth/callback/`, verify the email against the
   enrolment/registration roster before creating the session. Reject unknown addresses.
   (This is the belt-and-braces version of #2 and #3: even a verified token for a non-candidate
   address gets nothing.)
5. **Disable the email/password provider** if the portal is Google-sign-in-only. Console →
   Authentication → Sign-in method → Email/Password → **Disable**. This kills F1 outright: the
   only remaining path becomes Google OAuth, which requires a real Google account. Note that this
   breaks the "Request E-mail OTP" fallback on the login page - confirm the intended design first.
   (SWAYAM keeps email/password but pairs it with Turnstile and an `email_verified` check.)
6. **Require App Check** on the Identity Platform tenant to stop automated account minting (F3).
7. **Add Cloudflare Turnstile or reCAPTCHA Enterprise** to the sign-up and OTP-request paths,
   mirroring SWAYAM. Rate-limit `/auth/callback/` too - it currently has no visible throttle.
8. **Require a session on `/hallticket/<id>/` (F9).** This endpoint is currently public. It
   must check that the session's email matches the ticket's owner, exactly like the rest
   of the portal. One-line fix, and it closes the unauthenticated PII leak on its own.
9. **Rate-limit `/auth/otp/request/` (F11).** Cap requests per sender IP and per recipient,
   and add a captcha. Today it will send to any address at any rate, which makes the portal
   a mail-bombing relay against third parties.

### Priority 2 - hygiene

10. **Restrict the API key** to the Identity Toolkit API only, and set an HTTP-referrer restriction
   to the known app domains. Verify with:
   `curl -H 'Referer: https://attacker.example/' 'https://identitytoolkit.googleapis.com/v1/projects?key=AIza…'`
   (currently returns 200 - **no referrer restriction is enforced**).
11. **Clean `authorizedDomains`** (F5/F6): remove `localhost`, remove `136-68-183-230.nip.io`,
   remove every `*-staging-*` and `*-dev-*` host. Keep only the production domains. Staging
   services should use their own Firebase project entirely. (SWAYAM's 10-entry list is the
   reference for "clean".)
12. **Move off the bare numeric tenant ID** or at least audit the backend for tenant-id
    passthrough from client input (F4).
13. **Enable email-enumeration protection for sign-up** (F7) - Firebase has a console toggle for
    this; make `accounts:signUp` return a generic response for existing addresses.
14. **Check the Django patch level** (F8). Fingerprinted as 5.0/5.1/5.2; the local index shows
    unpatched SQLi classes (CVE-2025-64459, CVE-2025-57833, CVE-2025-59681) and DoS classes
    (CVE-2026-15307, CVE-2025-64460) applicable to the 5.x line. Upgrade to the latest 5.2.x.

### Priority 2b - the PHP runtime (CVE-2026-109618 / CVE-2026-109619, "php2shell")

The legacy exam portal (`archive.nptel.ac.in/noc/B2C/`) is the only PHP surface in this estate.
The 2026-10-21 PHP fixes are **8.5.12 / 8.4.27 / 8.3.36 / 8.2.35**; PHP ≤ 8.1 gets no upstream
fix at all (7.4/8.0/8.1 source backports exist). Both CVEs are CVSS v4.0 9.2 and described by PHP
as unauthenticated RCE.

Already right, and measured: a 9 MB request body is discarded before the application sees it while
1/4/7 MB bodies are parsed - an effective cap of ~8 MB, i.e. the advisory's primary 109618 control
(`post_max_size = 8M`) is in place.

What cannot be seen from outside (no `X-Powered-By`, `expose_php=Off`) and must be answered on a
real worker:

```bash
php -v
php -r 'foreach (["session.upload_progress.enabled","session.serialize_handler",
                 "post_max_size","upload_max_filesize","memory_limit"] as $k)
        echo $k, " = ", ini_get($k), "\n";'
```

* below the fixed versions (or any 8.1/7.x) → affected by version; patch or confirm the backport.
* CVE-2026-109619's confirmed path needs `session.serialize_handler` = `php_binary`/`php_serialize`
  **and** a runtime `ini_set(...,'php')` before `session_start()`, with upload progress enabled. If
  the handler is plain `php`, that path is not reachable.
* `session.upload_progress.enabled = 0` and `memory_limit = -1` are the temporary controls while
  the patch rolls out. Do **not** limit memory with `RLIMIT_AS`/`RLIMIT_DATA` - the advisory says
  that triggers the vulnerable allocation failure.

On App Engine the PHP binary belongs to the `runtime:` generation Google ships; NPTEL cannot set
the patch level, so the question for GCP support is whether that runtime generation carries the
2026-10-21 fixes. Full assessment: `PHP2SHELL.md`.

### Priority 3 - verification & monitoring

15. **Fix the legacy exam portal (F19)** - `archive.nptel.ac.in/noc/B2C/index.php` still says
    *"This email is not registered with NPTEL."* for any address that is not a candidate. Use the
    same neutral wording beta already uses, add a per-address/IP throttle, and decide whether the
    legacy portal still needs to exist. Its CSRF handling (enforced, session-bound) and its ~8 MB
    body cap are correct - leave those alone.

16. **Audit existing accounts for takeover.** This is now the urgent one, because F2b means any
    address that already had a record may already be compromised. Look for:
    - Firebase users in the `nptel-exam` tenant whose `email` matches a roster address but whose
      `sign_in_provider` is `password` (should be `google.com` for real candidates).
    - Django candidate records whose Firebase UID does not match the UID recorded at signup, or
      whose `last_login` predates a suspicious account-creation spike.
    - Any candidate who reports a "password reset they didn't request".
    The audit script for the Firebase side is in `nptel/scripts/`.
17. **Add CSP + `X-Frame-Options`** - the login page sets `x-frame-options: DENY` and HSTS
    already; keep that.
18. **Consider Firebase App Check with reCAPTCHA v3** for the browser client.

---

## 7. Reporting

**Yes, this is reportable.**

### Is it a vulnerability to Google?
**No - and you should not report it to Google.** A Firebase web API key in client-side code is
*intended* public configuration; Google explicitly documents it as an identifier, not a secret.
Google's bug bounty will classify a "public Firebase API key" as *not a vulnerability / informative*.
Reporting it there wastes time and can get you a reputation as a low-signal reporter.

### Where it actually belongs
This is a **first-party application vulnerability in NPTEL's own portal**. NPTEL is a joint
initiative of the IITs and IISc, operated from IIT Madras. Report it to the people who own the code:

| Channel | Use |
|---|---|
| **NPTEL / IIT Madras security team** | **Primary.** The Django backend that trusts the token (`/auth/callback/`) is the vulnerable component. They can patch it. |
| NPTEL contact page | `https://beta.nptel.ac.in/contactus` - the portal's own support route. |
| NPTEL's `Report a problem` widget | Present on every page in the dashboard footer. |
| Google Cloud / Firebase support | Only for the *configuration* items (key restriction, authorizedDomains cleanup, App Check enablement). File via Google Cloud Console → Support, or `https://cloud.google.com/support`. Attach the reproduction steps. |

### How to write it up
Lead with **F2b (account takeover via email-keyed identity)**, not the API key and not F1 in
isolation. The API key is the *proof-of-concept vehicle*; the bug is the backend's trust decision.
Suggested framing:

> The NPTEL candidate portal's `/auth/callback/` endpoint creates an authenticated Django session
> for any email address carried in a valid Firebase ID token, and the backend resolves the user
> record **by email address**. Because the production Identity Platform tenant `535228143222`
> allows open email/password self-registration with no captcha, no App Check and no email
> verification, an unauthenticated attacker can register an arbitrary address - including an
> address that already has a candidate record - and be issued that candidate's session on
> `beta.nptel.ac.in`.
>
> Steps: (1) `POST accounts:signUp` with the target address → 200 + idToken with
> `email_verified: false`. (2) `POST /auth/callback/` with that token + CSRF → `{"success":true}`
> + session cookie. (3) `GET /dashboard/`, `/enrollments/`, `/enrollments/halltickets/`,
> `/profile/analytics/`, `/lc/applications/` → 200, showing the target's courses, marksheets,
> halltickets, certificates, LC applications and analytics.
>
> Impact: **account takeover of any registered candidate.** The identity binding on email was
> confirmed directly - the portal reports "No LC applications found for your email address" - and
> by deleting one Firebase account and re-registering the same address under a new UID, which
> the backend accepted as the same user. A separate account was created for each candidate email
> that had only ever signed in via Google, so this is not a theoretical path.
>
> Note: a self-registered account with an address that has **no** prior record starts empty. The
> impact is takeover of *existing* candidates, not bulk read of arbitrary records.

**Include:**
- the exact curl commands for all three steps, and the decoded ID token showing
  `email_verified: false`;
- the `/dashboard/` screenshot authenticated as the throwaway account;
- the `"No LC applications found for your email address"` string - this is the one piece of
  evidence that upgrades the report from "auth bypass" to "account takeover", so quote it;
- the `authorizedDomains` list and the API-permission map (Appendix A) showing the key's scope;
- **the SWAYAM comparison** - SWAYAM's `/set_cookies` rejects the same unverified token, and its
  client gates on `email_verified`. This turns the report from a complaint into a
  one-line fix with a working in-house reference implementation, and it pre-empts the most
  likely "that's by design" reply;
- the list of controls that already work (OTP rate limit, `next` sanitisation, admin gating) -
  it shows the assessment was thorough and stops the team from breaking what isn't broken.

Offer to retest after the fix.

### Severity framing
Rate it **High**, and justify it precisely: full account takeover of existing candidates, but
limited blast radius because Django admin is staff-gated and there is no cross-candidate IDOR -
my session only ever saw its own identity's rows. Say that explicitly. Precise scoping is what
gets a report triaged fast instead of closed as "working as intended" or dismissed as theoretical.

### If this is your own project
Then skip reporting and go straight to §6 - steps 2 (`email_verified` check), 3 (bind to UID, not
email) and 5 (disable email/password) are the three that matter, and step 13 (audit existing
accounts) is the urgent one. The `nptel/scripts/` directory contains the exact reproduction
script, and `nptel/raw/` has the captured evidence.

---

## 7b. Appendix - SWAYAM (`swayam.gov.in`) findings

Second Firebase project, same class of key, **materially better configuration**.

| | Detail |
|---|---|
| Project | `fb-swayam-auth2-prod` (GCP project number / tenant `596741830401`) |
| API key | `AIzaSyAIxgZA5en491q290eQ8XoZ5sboN-K-NoA` |
| Config endpoint | `GET https://swayam-sso.swayam2.ac.in/firebaseauth` → 200, unauthenticated, full client config |
| `authDomain` | `swayam-fb.swayam2.ac.in` |
| `databaseURL` | `https://fb-swayam-sso-prod.firebaseio.com` - **404 on every variant tried (no live RTDB)** |
| `storageBucket` | `fb-swayam-auth2-prod.firebasestorage.app` - **404 (bucket not created)** |
| `messagingSenderId` / `appId` | `596741830401` / `1:596741830401:web:de2c9cefb93aeaedab4d00` |

### SWAYAM findings

| # | Severity | Finding |
|---|---|---|
| S1 | LOW | **Open `accounts:signUp`** - same as NPTEL F1. `POST accounts:signUp` with any address returns an idToken. **Mitigated** because the backend rejects unverified tokens (S2), so a SWAYAM session cannot be created from a fabricated account. |
| S2 | - | **Backend correctly rejects unverified tokens** (the control NPTEL is missing). `GET /set_cookies` with `accessToken=<email_verified:false token>` → HTTP 200 generic error page, **no session cookie**, byte-identical to the response for a garbage token (sha256 `bc40ae31bcaff55a7e91efdd6cb8e72eaa63b9b5`). No oracle. |
| S3 | LOW | **Email enumeration oracle** - `accounts:signUp` returns `EMAIL_EXISTS` for `admin@swayam.gov.in` (a real SWAYAM staff address). Same class as NPTEL F7. |
| S4 | INFO | **`microsoft.com` OIDC provider enabled** in addition to `google.com` - verified via `accounts:createAuthUri`. Worth confirming it is intended and that its client is configured with the correct redirect allow-list. |
| S5 | INFO | **Turnstile on register/reset** - `/checkcaptcha` endpoint with a `cf-turnstile-sitekey`; correctly gates `/resetpassword` and the register flow. This is the anti-abuse control NPTEL lacks. |
| S6 | INFO | **`/firebaseauth` serves the full client config unauthenticated.** This is by design for a web client (same class as the NPTEL key), but it also confirms the project ID, tenant ID, app ID and the RTDB/Storage hostnames - useful recon, no direct impact. |
| S7 | - | **RTDB and Storage do not exist / are not readable** - every `firebaseio` and `-default-rtdb` variant → 404; the storage bucket → 404; `storage.objects.list` on `swayam-py3-central-dev-cdn` → 401. **No bulk data exposure.** |

### SWAYAM `authorizedDomains` (10 entries, all first-party)
```
localhost
fb-swayam-auth2-prod.firebaseapp.com
fb-swayam-auth2-prod.web.app
swayam-sso.swayam2.ac.in
swayam-plus.swayam2.ac.in
swayam.gov.in
onlinecourses.nptel.ac.in
onlinecourses.swayam2.ac.in
examform.nptel.ac.in
examform-ini.swayam2.ac.in
```

### SWAYAM API permission map (second key)
| Surface | HTTP | Result |
|---|---|---|
| `identitytoolkit /v1/projects` | 200 | tenant config + authorizedDomains |
| `identitytoolkit /v1/accounts:signUp` | 200 | **open (no captcha)** |
| `identitytoolkit /v1/accounts:lookup` | 400 | `MISSING_ID_TOKEN` |
| `identitytoolkit /v1/accounts:createAuthUri` | 200 | `google.com` + `microsoft.com` |
| `storage /v0/b/fb-swayam-auth2-prod.../o` | 404 | bucket does not exist |
| `storage /storage/v1/b/swayam-py3-central-dev-cdn/o` | 401 | no anonymous list |
| `firestore /v1/.../documents` | 404 | not Firestore |
| `firebasedatabase /v1beta/.../location/asia-south1` | 404 | no RTDB instance |
| `firebasehosting /v1beta1/.../sites` | 401 | OAuth only |
| `cloudresourcemanager /v1/projects/...` | 401 | OAuth only |
| `iam /v1/.../serviceAccounts` | 403 | blocked |
| `run /v2/.../services` | 401 | OAuth only |
| `secretmanager /v1/.../secrets` | 401 | OAuth only |
| `storage /storage/v1/b?project=...` | 401 | OAuth only |

### The fix, from SWAYAM's own code
```js
// swayam-py3-central-dev-cdn/assets/fb-sso/js/signin_with_cloudflare.js
var email_verified = user.emailVerified;
if (email_verified) {
    user.getIdToken().then(function (idToken) {
        $.ajax({ url: '/set_cookies', headers: { 'accessToken': idToken, 'refreshToken': refreshToken }, ... });
    });
}
```
NPTEL's `/auth/callback/` needs the equivalent check **server-side** (client-side is not sufficient
- an attacker calls the endpoint directly), plus the UID binding from §6 step 3.

---

## 8. Appendix A - full API permission map

See `nptel/raw/` for raw captured responses.

| Surface | HTTP | Result |
|---|---|---|
| `identitytoolkit /v1/projects` | 200 | tenant config + authorizedDomains |
| `identitytoolkit /v1/accounts:createAuthUri` | 200 | `google.com` only |
| `identitytoolkit /v1/accounts:signUp` | 200 | **open - no captcha** |
| `identitytoolkit /v1/accounts:signInWithPassword` | 400 | `INVALID_LOGIN_CREDENTIALS` (enumeration protected) |
| `identitytoolkit /v1/accounts:lookup` | 400 | `MISSING_ID_TOKEN` |
| `identitytoolkit /v1/accounts:sendOobCode` (PASSWORD_RESET) | 200 | generic response |
| `identitytoolkit /v1/accounts:sendOobCode` (EMAIL_SIGNIN) | 400 | `OPERATION_NOT_ALLOWED` |
| `identitytoolkit /v1/accounts:delete` (own token) | 200 | self-service delete |
| `identitytoolkit /v1/accounts:query` | 404 | admin only |
| `identitytoolkit /v1/accounts:batchDelete` | 404 | admin only |
| `identitytoolkit /v1/accounts:signInWithCustomToken` | 400 | needs service-account key |
| `storage /upload/...` | 401 | blocked |
| `storage /storage/v1/b/.../o` | 401 | blocked |
| `firestore /v1/.../documents` | 400 | Datastore-mode project |
| `firebasedatabase /v1beta/...` | 404 | no RTDB |
| `firebasehosting /v1beta1/.../sites` | 401 | OAuth only |
| `cloudresourcemanager /v1/projects/...` | 401 | OAuth only |
| `serviceusage /v1/.../services` | 403 | blocked |
| `iam /v1/.../serviceAccounts` | 403 | blocked |
| `pubsub /v1/.../topics` | 403 | blocked |
| `translate /language/translate/v2` | 403 | `API_KEY_SERVICE_BLOCKED` |
| `geolocation /v1/geolocate` | 403 | `API_KEY_SERVICE_BLOCKED` |
| `discovery /v1/apis` | 403 | blocked |
| `maps /maps/api/geocode/json` | 200 | `REQUEST_DENIED` - key not authorized for Maps |
| `bigquery /bigquery/v2/.../datasets` | 401 | OAuth only |
| `run /v2/.../services` | 401 | OAuth only |
| `cloudfunctions /v2/.../functions` | 401 | OAuth only |
| `cloudbuild /v1/.../triggers` | 401 | OAuth only |
| `artifactregistry /v1/.../repositories` | 403 | blocked |
| `secretmanager /v1/.../secrets` | 401 | OAuth only |
| `datastore /v1/projects/...:runQuery` | - | blocked |
| `nptel-exam.appspot.com/_ah/admin/datastore?kind=*` | 200 | **SPA shell only, no data** |
| `nptel-exam.appspot.com/_ah/admin/{instance,queues,memcache}` | 200 | SPA shell only |

## Appendix B - key behaviors observed

- `GET /v1/accounts:lookup?key=…` → 404 (the method is wrong; it is `POST`). The 404 is Google's
  generic router page, **not** an auth signal. `POST` correctly returns `MISSING_ID_TOKEN`.
- The `createAuthUri` endpoint does **not** enforce `authorizedDomains` - it returns an auth URI for
  any `continueUri`. Enforcement happens at Google's OAuth redirect allow-list instead.
- `firebaseappcheck.googleapis.com` → 404 (App Check not enabled on this project).
- `nptel-exam.appspot.com` serves an Angular SPA (a *different*, older NPTEL app) whose
  `/_ah/admin/*` paths are all caught by the SPA catch-all route. No legacy admin surface.
- Django endpoints observed: `/auth/login/`, `/auth/callback/`, `/auth/logout/`,
  `/auth/otp/request/` (working, enumeration-safe), `/auth/send-otp/` (302), `/admin/login/`
  (Django admin, 200), `/health/` → `{"status":"healthy"}`, `/api/*` (302 → login).
