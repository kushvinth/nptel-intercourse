# F1 - Recheck Results

**Date:** 2026-12-23  
**Status:** EXISTS  

## Test Performed

```bash
# Create account with unique email
curl -s "https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=AIzaSyAIxgZA5en491q290eQ8XoZ5sboN-K-NoA" \
  -H "Content-Type: application/json" \
  -d '{"email":"f1f2-roundtrip-29083@example.invalid","password":"TestPass123!","returnSecureToken":true}'
```

## Result

- HTTP 200
- Valid JWT returned
- `email_verified: false` in JWT payload
- No captcha required
- No rate limit observed
- No App Check required

## Verdict

**EXISTS.** No changes since October 2026. Open signup still works exactly as originally reported.
