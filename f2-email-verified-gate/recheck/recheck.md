# F2 - Recheck Results

**Date:** 2026-12-23  
**Status:** PATCHED  

## Test Performed

```bash
# Create an unverified account
TOKEN=$(curl -s "https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=AIzaSyAIxgZA5en491q290eQ8XoZ5sboN-K-NoA" \
  -H "Content-Type: application/json" \
  -d '{"email":"f2-check-20261223@example.invalid","password":"TestPass123!","returnSecureToken":true}' \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['idToken'])")

# Get CSRF
curl -s -c /tmp/cookies.txt 'https://beta.nptel.ac.in/auth/login/' -o /dev/null
CSRFTOKEN=$(grep csrftoken /tmp/cookies.txt | awk '{print $NF}')

# Hit callback
curl -s -b /tmp/cookies.txt \
  -X POST "https://beta.nptel.ac.in/auth/callback/" \
  -H "Content-Type: application/json" \
  -H "X-CSRFToken: $CSRFTOKEN" \
  -H "Referer: https://beta.nptel.ac.in/auth/login/" \
  -d "{\"idToken\":\"$TOKEN\",\"next\":\"/\"}"
```

## Result

```json
{"success": false, "error": "email_not_verified"}
HTTP: 403
```

## Verdict

**PATCHED.** The backend now checks `email_verified` and rejects unverified tokens with a clear error message. This is exactly the fix recommended in the original report (Priority 1, step 2).

The JWT payload clearly contains `"email_verified": false`, and the backend correctly rejects it. The one-line fix is in place.

## Build Hash Change

- **Before patch:** `ceaba538`
- **After patch:** `dde1c6f1`

Both staging and prod now share the same hash, confirming the F2 fix was deployed to production.
