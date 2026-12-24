# NPTEL Attack Chain - How the vulnerabilities work together

## The Big Picture

The NPTEL exam portal (`beta.nptel.ac.in`) had a series of compounding vulnerabilities
that, in combination, allowed an attacker with zero credentials to access any candidate's
full profile, hall tickets, and marksheets.

---

## Chain A: Full Account Takeover (NOW PATCHED - was CRITICAL)

### Step 1: Open Firebase Signup (F1)

```
POST identitytoolkit /v1/accounts:signUp?key=<public_key>
Body: {email: "<victims-email>", password: "anything"}
→ 200, idToken (email_verified: false)
```

No captcha, no rate limit, no email verification needed.

### Step 2: Firebase Callback (F2 - PATCHED)

```
POST https://beta.nptel.ac.in/auth/callback/
Body: {idToken: "<token-from-step-1>", next: "/"}
→ 200 (was), 403 email_not_verified (now, patched)
```

Django backend accepted ANY Firebase token, didn't check `email_verified` flag.

### Step 3: Email-Keyed Identity (F2b - PATCHED)

The Django backend resolves users by EMAIL, not Firebase UID:

> "No LC applications found for your email address"

So signing up with a victim's email = getting their account. Full session with:
profile, 7 courses, hall tickets, marksheet. Proven on real account:
`<redacted>@gmail.com`.

### Step 4: Persistence (F10)

The attacker's session outlives the Firebase account:

- Delete Firebase account → still authenticated
- Re-mint same email → new session
- Real owner can never claim it back (EMAIL_EXISTS)

Mitigated by F2 patch, but F9 (hall ticket) still leaks data.

### Proof on real account

```
Email: <redacted>@gmail.com
→ Full name: <redacted>
→ DOB: <redacted-dob>
→ 2 phone numbers
→ Home address in Andhra Pradesh
→ SC/ST category
→ College info, roll number, Local Chapter ID
→ 7 enrolled courses with NOC IDs
→ Hall tickets with exam centre + venue address
→ Marksheet with per-course Assignment/25 + Exam/75 + Final/100 scores
```

Data matched against the college's own published Local Chapter circular.

---

## Chain B: Hall Ticket Data Leak (STILL EXISTS - HIGH)

### The exploit: unauthenticated GET

```
curl https://beta.nptel.ac.in/hallticket/HT-XXXX-XXXX-XXXX/
→ 200, 755KB PDF
```

No Cookie, no Authorization, no session, no rate limit.
Only gate: the ID in the URL (good entropy - 8 mutations → 404).

### Data in PDF

- Name, DOB, NOC registration number
- Exam date, exam centre name
- Full venue address

Same ID from October 2026 audit still works in December 2026. Untouched since the audit.

### How to get hall ticket IDs

1. From the victim's own portal (via F2b takeover)
2. College Local Chapter circulars (published publicly)
3. Candidate sharing their own hall ticket
4. Shared drives, screenshots, social media

---

## Chain C: Reconnaissance at Scale (STILL EXISTS - HIGH)

Three parallel paths, all zero-auth.

### Path 1: GCS Bucket Listing (F14)

```
curl https://storage.googleapis.com/seek-assets-cdn/
→ 200, 145,820 object names
```

No API key, no token, no rate limit. Reveals: platform architecture, API surface, feature tree.

### Path 2: Course Catalogue (F15)

```
curl https://swayam.gov.in/m/allcourses
→ 200, 3.3MB JSON with 2,160 courses
```

Each record ships `course_admin_email: <code>@swayam2.ac.in`. 469 institutes, IIT Kharagpur largest (223 courses) → BEC/phishing target list.

### Path 3: Firebase Config Leak (F16)

`authorizedDomains`: 18 entries. Internal staging hosts, nip.io debug, localhost → live inventory of authentication endpoints.

---

## Chain D: Email OTP - The Second Route In (STILL EXISTS - HIGH)

### Why this matters

F2b (Firebase signup → callback) only works for addresses that don't already have a Firebase identity (`signUp` returns EMAIL_EXISTS for registered addresses).

301 of 496 harvested addresses already hold a Firebase identity. F2b cannot reach them.

The OTP flow is INDEPENDENT of Firebase. It works for ALL addresses, including the ones F2b can't reach.

### Step 1: Request OTP

```
POST /auth/otp/request/ {email: "victim@example.com"}
→ 200 OTP sent
```

Now requires CSRF cookie (hardened from original).

### Step 2: Verify OTP

```
POST /auth/otp/verify/ {email: "victim@example.com", code: "123456"}
→ 200, full Django session
```

Code verified from ANY session (not bound to the request session). 6-digit code, 10 tries per 240s, brute-forceable at scale.

### Complementary paths

| Path | Works for | Doesn't work for |
|------|-----------|-----------------|
| **F2b** (Firebase signup) | Addresses with NO Firebase identity | Already registered via Google sign-in |
| **F13** (OTP login) | ALL addresses | Requires real OTP code |

Together they cover the whole candidate population.

---

## Summary

| Chain | Status | Impact |
|-------|--------|--------|
| A: Full account takeover | **PATCHED** | Was CRITICAL - proven on real account |
| B: Hall ticket leak | **EXISTS** | HIGH - real candidate PII, unauthenticated |
| C: Recon at scale | **EXISTS** | HIGH - 145K objects, 2K emails, 18 hosts |
| D: OTP second route | **EXISTS** | HIGH - works for all addresses |

The F2 patch was the right fix for the headline vulnerability. But NPTEL stopped there -
the remaining findings still expose substantial real candidate data and offer
reconnaissance at zero cost.