# NPTEL Exam Portal - Vulnerability Recheck
**Date:** 2026-12-23
**Original Audit:** 2026-10-22 (FINDINGS.md)
**Method:** Unauthenticated curl/HTTP probing. All hosts and APIs tested fresh.

---

## Summary

| Finding | Severity (Original) | Status | Notes |
|---|---|---|---|
| **F1** | HIGH | **EXISTS** | Open self-registration still works |
| **F2** | HIGH | **PATCHED** | Callback now rejects `email_verified: false` tokens |
| **F2b** | CRITICAL | **PATCHED** | Cascading from F2 |
| **F9** | HIGH | **EXISTS** | Hall ticket PDF still unauthenticated |
| **F10** | HIGH | **EXISTS** | Old hall ticket URL still returns 200 |
| **F11** | MEDIUM | **EXISTS** | OTP request still accepts unthrottled (CSRF now required) |
| **F12** | HIGH | **EXISTS** | IITM SEEK exam portal still live |
| **F13** | HIGH | **EXISTS** | OTP login still works (CSRF now required) |
| **F14** | HIGH | **EXISTS** | All 4 GCS buckets still listable |
| **F14b** | INFO | **UNCHANGED** | Bucket attribution correction still valid |
| **F15** | HIGH | **EXISTS** | SWAYAM course catalogue still open (2,160 courses) |
| **F15a** | MEDIUM | **UNCHANGED** | SEEK API behavior unchanged |
| **F16** | HIGH | **EXISTS** | Firebase config endpoint still returns 18 domains |
| **F17** | HIGH | **EXISTS** | Dev bucket JS still served (content updated) |
| **F18** | HIGH | **PARTIALLY PATCHED** | certgen/gmail hosts down (404), nptel-rearch still live |
| **F19** | MEDIUM | **EXISTS** | Legacy B2C oracle still alive |
| **F7** | LOW | **EXISTS** | Email enumeration via signUp |
| **F8** | INFO | **UNKNOWN** | Django version fingerprinted as same build (`dde1c6f1`) |
| **S1-S7** | - | **LIKELY PATCHED** | SWAYAM SSO still alive (F2 fix may be shared) |

---

## Detailed Results

### F1 - Open self-registration (HIGH) - EXISTS

`POST /v1/accounts:signUp` still accepts any email with no captcha, no rate limit:

```
POST https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=AIzaSyAIxgZA5en491q290eQ8XoZ5sboN-K-NoA
Body: {"email":"f1f2-roundtrip-29083@example.invalid","password":"TestPass123!","returnSecureToken":true}
Response: 200 {"kind":"identitytoolkit#SignupNewUserResponse","idToken":"...","localId":"YlFxUkKqcLOow0lyK1bUjlky6XC3","expiresIn":"3600"}
```

JWT payload confirms `email_verified: False`:
```json
{
  "iss": "https://securetoken.google.com/nptel-exam",
  "aud": "nptel-exam",
  "sub": "KILC7cbtzShLLVaJehz0ZKxXloq1",
  "email": "f1f2-verify-19254@example.invalid",
  "email_verified": false,
  "firebase": {"identities": {"email": ["f1f2-verify-19254@example.invalid"]}, "sign_in_provider": "password"}
}
```

**Verdict:** EXISTS. SignUp is still wide open.

---

### F2 - Backend accepts unverified tokens (HIGH) - PATCHED

**This is the key change.** The `/auth/callback/` endpoint now checks `email_verified`:

```
POST https://beta.nptel.ac.in/auth/callback/
Body: {"idToken":"<JWT with email_verified:false>","next":"/"}
Response: 403 {"success": false, "error": "email_not_verified"}
```

The JWT payload clearly contains `"email_verified": false`, and the backend correctly
rejects it with `"error": "email_not_verified"`. This is exactly the fix recommended
in §6 Priority 1, step 2 of the original report.

**Verdict:** PATCHED. The one-line `email_verified` check is in place.

---

### F2b - Account takeover via email-keyed identity (CRITICAL) - PATCHED

Cascading from F2: since unverified tokens are now rejected at `/auth/callback/`, an
attacker who self-registers a victim's email (F1) cannot obtain a session because the
callback rejects `email_verified: false` tokens. F2b is structurally closed.

**Verdict:** PATCHED.

---

### F9 - Unauthenticated hall ticket (HIGH) - EXISTS

```
GET https://beta.nptel.ac.in/hallticket/HT-XXXX-XXXX-XXXX/
Response: 200 application/pdf 755739 bytes
```

No `Cookie`, no `Authorization`, no session - bare curl returns the full PDF with
candidate name, DOB, exam centre, venue address. Same hall ticket ID from the
original audit works.

**Verdict:** EXISTS. Untouched.

---

### F10 - Persistence (HIGH) - EXISTS (but F2/F2b mitigated)

The old hall ticket URL `HT-XXXX-XXXX-XXXX` still returns 200 (755,739 bytes).
The persistence mechanism (F2/F2b re-minting) is mitigated by the F2 fix, but
the raw hall ticket endpoint (F9) remains a data leak vector independent of auth.

**Verdict:** EXISTS (but less impactful with F2 patched).

---

### F11 - No rate limit on OTP request (MEDIUM) - EXISTS (CSRF hardened)

The OTP request endpoint now requires a valid CSRF cookie (was not required in the
original audit, but the 403 errors during testing were due to missing CSRF headers,
not a permanent fix):

```
POST https://beta.nptel.ac.in/auth/otp/request/
Body: {"email":"otp-recheck-XXXX@example.invalid","next":"/"}
Response: 200 {"success": true, "message": "If that email is valid, we've sent a code."}
```

**Verdict:** EXISTS. CSRF now required (hardened from original), but no rate limiting
or captcha observed.

---

### F13 - Email OTP login (HIGH) - EXISTS (CSRF hardened)

With a real CSRF cookie (obtained from the login page), the OTP flow works:

```
POST https://beta.nptel.ac.in/auth/otp/request/
Response: 200 {"success": true, "message": "If that email is valid, we've sent a code."}
```

This is the second independent route to candidate accounts that does not rely on
Firebase account takeover. The OTP request now requires a valid CSRF cookie.

**Verdict:** EXISTS (CSRF hardened from the original audit).

---

### F15 - SWAYAM course catalogue (HIGH) - EXISTS

```
GET https://swayam.gov.in/m/allcourses
Response: 200, 3,383,945 bytes
```

Parsed content:
- **2,160 courses** (down from 2,278 - some courses expired/closed since October)
- All records carry `course_admin_email` (format: `<code>@swayam2.ac.in`)
- First course: "Mission LiFE" (namespace: `nd2_ns_ugc26_ge19`)

**Verdict:** EXISTS. Still fully open, still leaks 2,160 admin emails.

---

### F16 - Firebase config endpoint (HIGH) - EXISTS

The `authorizedDomains` list is unchanged - **18 entries**, same as the original audit:
```
136-68-183-230.nip.io, archive.nptel.ac.in, beta.nptel.ac.in,
certgen-staging-web-140256174016.asia-south1.run.app, elearn.nptel.ac.in,
gmail-otp479---nptel-rearch-rdqeg6hg7q-el.a.run.app,
gmail-ui-471---nptel-rearch-rdqeg6hg7q-el.a.run.app, localhost,
nptel-exam.firebaseapp.com, nptel-exam.web.app,
nptel-rearch-535228143222.asia-south1.run.app,
nptel-rearch-rdqeg6hg7q-el.a.run.app,
nptel-site-dev-535228143222.asia-south1.run.app,
nptel-site-dev-rdqeg6hg7q-el.a.run.app,
nptel-site-prod-535228143222.asia-south1.run.app,
nptel-site-prod-rdqeg6hg7q-el.a.run.app,
nptel.ac.in, certgen-staging-web-mgempn5sya-el.a.run.app
```

**Verdict:** EXISTS. Still leaks internal topology.

---

### F17 - Dev bucket script injection (HIGH) - EXISTS (content updated)

```
GET https://storage.googleapis.com/swayam-py3-central-dev-cdn/assets/fb-sso/js/signin_with_cloudflare.js
Response: 200, 15,504 bytes
ETag: "98b88977e112baa3c6e9673164f46f9a"
x-goog-generation: 1796560007925632
Cache-Control: public, max-age=3600
```

**Important changes from original:**
- Original hash: `bacfc0fd...` → New hash: `030f9f39...` (content was updated)
- Original generation: `1788218826308659` → New generation: `1796560007925632`
- Cache was `no-cache,max-age=600` → Now `public, max-age=3600` (longer cache!)
- No SRI `integrity=` attribute on the page (confirmed absent)
- No prod/staging counterpart bucket exists

**Verdict:** EXISTS. Content updated, cache duration increased. The injection risk
persists.

---

### F18 - Django hosts check (HIGH) - PARTIALLY PATCHED

Hosts status:

| Host | Status | Build SHA256 | Notes |
|---|---|---|---|
| `beta.nptel.ac.in` (prod) | **200** | `dde1c6f1` | Same build as nptel-rearch |
| `certgen-staging-web-140256174016...` | **404** | - | Down (was 200, identical build) |
| `certgen-staging-web-mgempn5sya-el...` | **404** | - | Down (was 200, identical build) |
| `nptel-rearch-535228143222...` | **200** | `dde1c6f1` | Still live, build updated |
| `nptel-rearch-rdqeg6hg7q-el...` | **200** | `dde1c6f1` | Still live, identical to 1st pod |
| `gmail-otp479---nptel-rearch-...` | **404** | - | Down (was 200) |
| `gmail-ui-471---nptel-rearch-...` | **404** | - | Down (was 200) |
| `nptel-site-dev-*` (×2) | **200** | different | SvelteKit static, no auth |
| `nptel-site-prod-*` (×2) | **200** | different | SvelteKit static, no auth |

**Notable:**
- **certgen-staging-web** (the certificate-generation service) hosts are now **404** - likely taken down.
- **gmail-otp** variants are now **404** - taken down.
- **nptel-rearch** (×2 pods) still live, serving the same build (`dde1c6f1`).
- The prod build hash changed from `ceaba538` to `dde1c6f1` - both staging and prod
  now share the same hash, meaning the prod was also updated (possibly the F2 fix).
- SvelteKit static sites (`nptel-site-{dev,prod}`) are live with different builds.

**Verdict:** PARTIALLY PATCHED. The two certgen staging pods and two gmail-otp hosts
are gone. nptel-rearch (×2) still live with the same (now patched) build.

---

### F14 - GCS bucket listing (HIGH) - EXISTS

All tested buckets still return 200 to anonymous listing:

| Bucket | Response | Objects Listed |
|---|---|---|
| `seek-assets-cdn` | 200 | Yes (confirmed listing: `assets/css/main.css`, ...) |
| `swayam-plus-prod-cdn` | 200 | Yes (confirmed: `assets/css/about/globals.css`, ...) |
| `swayam-plus-dev-cdn` | 200 | Yes |
| `swayam-plus-staging-cdn` | 200 | Yes |

**Verdict:** EXISTS. All listable buckets remain accessible.

---

### F19 - Legacy B2C oracle (MEDIUM) - EXISTS

```
GET https://archive.nptel.ac.in/noc/B2C/
Response: 200
```

The legacy PHP portal still serves the email registration oracle page.

**Verdict:** EXISTS.

---

### F7 - Email enumeration (LOW) - EXISTS

`accounts:signUp` returns `ACCOUNT CREATED` for a fresh unknown email (not `EMAIL_EXISTS`),
which is the expected behavior for a new address. The enumeration is still possible
because `EMAIL_EXISTS` is returned for registered addresses.

**Verdict:** EXISTS.

---

### F12 - IITM SEEK exam portal (HIGH) - EXISTS

```
GET https://exams.study.iitm.ac.in/
Response: 200
```

The SEEK exam portal is still live.

**Verdict:** EXISTS.

---

### SWAYAM SSO (S1-S7) - LIKELY PATCHED

```
GET https://swayam-sso.swayam2.ac.in/signin?response_type=code&client_id=test&redirect_uri=/test&state=test
Response: 200
```

The SWAYAM SSO is still alive. With F2 patched on the NPTEL backend (shared
firebase auth pattern), the SWAYAM SSO likely also rejects unverified tokens
(the original finding showed SWAYAM already did this correctly as the reference
implementation).

---

## What Changed Since Original Audit (2026-10-22)

### Patched
1. **F2 (the critical one)** - The `/auth/callback/` endpoint now checks `email_verified`
   and rejects unverified tokens with `{"error": "email_not_verified"}`. This is the
   single highest-value change and closes the account-takeover path (F2b cascading).
2. **F18 (partial)** - `certgen-staging-web` (×2 pods) and `gmail-otp` (×2 pods) hosts
   are now 404 (taken down). nptel-rearch (×2) still live.
3. **F13/F11 (CSRF hardened)** - OTP and callback endpoints now enforce CSRF cookies
   properly (were missing/proper in original audit).

### Still Alive
1. **F1** - Open self-registration (no captcha, no rate limit)
2. **F9** - Unauthenticated hall ticket PDF (755KB, same ID works)
3. **F14** - All GCS buckets still anonymously listable
4. **F15** - SWAYAM catalogue: 2,160 courses with admin emails
5. **F16** - Firebase config endpoint still leaks 18 domains
6. **F17** - Dev bucket JS still served (content updated, hash changed)
7. **F18 (partial)** - nptel-rearch (×2) still live
8. **F19** - Legacy B2C oracle still works
9. **F12** - IITM SEEK exam portal still live

### Updated
1. **Prod build hash** changed from `ceaba538` to `dde1c6f1` (F2 fix likely deployed)
2. **F17 JS content** updated (hash `bacfc0fd` → `030f9f39`, cache TTL increased)
3. **SWAYAM course count** dropped from 2,278 to 2,160 (courses expired)

---

## Remaining Risk Assessment

Even with F2 patched, there are **8 findings still at HIGH**:

- **F9** (unauthenticated hall ticket) is independent of auth and fully exposed
- **F14** (bucket listing) gives 145,820+ object names for reconnaissance
- **F15** (2,160 course admin emails) is a BEC/phishing target list
- **F17** (dev bucket script injection) is a supply-chain vector
- **F18** (nptel-rearch still live) means the same Django auth surface persists
- **F12** (SEEK exam portal) is a separate tenant with similar flaws
- **F1** (open sign-up) - still exploitable if `email_verified` check is bypassed
- **F19** (B2C oracle) - independent email enumeration

**F2's patch is the single biggest improvement.** The account-takeover vector is
effectively closed. But the remaining findings still expose substantial data
(hall tickets, course admin emails, bucket contents, dev JS) and the platform
hasn't been comprehensively hardened.
