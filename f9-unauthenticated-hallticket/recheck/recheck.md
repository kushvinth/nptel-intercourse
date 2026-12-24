# F9 - Recheck Results

**Date:** 2026-12-23  
**Status:** EXISTS  

## Test Performed

```bash
curl -s -o /dev/null -w "%{http_code} %{size_download}" \
  https://beta.nptel.ac.in/hallticket/HT-XXXX-XXXX-XXXX/
```

## Result

```
HTTP: 200
Size: 755,739 bytes
```

Same hall ticket ID from October 2026 still returns 200. The PDF is 755KB and contains the same candidate data: name, DOB, exam centre, venue address, NOC registration number.

## Additional Tests

```bash
# IDOR check - invalid IDs get tiny response
curl -s -o /dev/null -w "%{size_download}" \
  https://beta.nptel.ac.in/hallticket/HT-AAAA-BBBB-CCCC/
# → 9 bytes (error page)

curl -s -o /dev/null -w "%{size_download}" \
  https://beta.nptel.ac.in/hallticket/HT-1234-5678-ABCDEF/
# → 9 bytes (error page)
```

## Verdict

**EXISTS.** Untouched since the October 2026 audit. The hall ticket endpoint remains completely unauthenticated - no session, no auth header, no rate limit, no CSRF. The only protection is the ID in the URL.
