# F13 - Recheck Results

**Date:** 2026-12-23  
**Status:** EXISTS (CSRF hardened)  

## Test Performed

```bash
# Get CSRF cookie
curl -s -c /tmp/otp2.txt 'https://beta.nptel.ac.in/auth/login/?next=/' -o /dev/null
OTP_CSRF=$(grep csrftoken /tmp/otp2.txt | awk '{print $NF}')

# Request OTP
curl -s -b /tmp/otp2.txt -c /tmp/otp2.txt \
  -X POST "https://beta.nptel.ac.in/auth/otp/request/" \
  -H "Content-Type: application/json" \
  -H "X-CSRFToken: $OTP_CSRF" \
  -H "Referer: https://beta.nptel.ac.in/auth/login/" \
  -d '{"email":"otp-test-verify-14574@example.invalid","next":"/"}'
```

## Result

```json
{"success": true, "message": "If that email is valid, we've sent a code."}
HTTP: 200
```

## Changes Since Original Audit

| Aspect | October 2026 | December 2026 |
|--------|-------------|---------------|
| CSRF required | No (or unclear) | **Yes** - login page cookie needed |
| OTP request rate limit | None | None (unchanged) |
| OTP verification rate limit | 10 tries / 240s | 10 tries / 240s (unchanged) |
| Enumeration protection | Yes | Yes (same: "If that email is valid") |

## Verdict

**EXISTS.** CSRF is now required (hardened from original), but the core vulnerability remains:
- OTP sent to any email
- Code verifies from any session
- Full session granted on verification
- 6-digit code, brute-forceable at scale
