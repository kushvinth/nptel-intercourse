# F1 - Open Firebase Self-Registration

**Severity:** HIGH  
**Status:** EXISTS  
**CVE:** -  
**CVSS:** 7.5 (AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N)  

---

## What It Is

NPTEL's Firebase Identity Platform `accounts:signUp` endpoint accepts any email/password combo with zero restrictions:
- No captcha / reCAPTCHA
- No rate limiting
- No email verification required
- No App Check

The API key is public (by design for Firebase web clients): `AIzaSyAIxgZA5en491q290eQ8XoZ5sboN-K-NoA`

## Attack Vector

Anyone can create a Firebase account in the production auth tenant and get a valid JWT token, even with `email_verified: false`.

## Why It Matters

- Step 1 of the account takeover chain (F1 → F2 → F2b)
- Even with F2 patched, it enables email enumeration and mail bombing
- If the `email_verified` check is ever bypassed, this is the entry point

## Proof

```bash
curl -s "https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=AIzaSyAIxgZA5en491q290eQ8XoZ5sboN-K-NoA" \
  -H "Content-Type: application/json" \
  -d '{"email":"test@example.com","password":"TestPass123!","returnSecureToken":true}'
```

Returns 200 with a valid JWT: `{"email_verified": false}`

## Current Status (Dec 2026)

**EXISTS.** Open signup unchanged. No captcha, no rate limit, still wide open.

## Related Findings

- **F2** - Backend accepts the unverified tokens (now patched)
- **F2b** - Account takeover via email binding (now patched)
- **F7** - Email enumeration via signup
- **F11** - No rate limit on OTP request
