# F14 - Recheck Results

**Date:** 2026-12-23  
**Status:** EXISTS  

## Test Performed

```bash
curl -s -o /dev/null -w "HTTP:%{http_code}" \
  "https://storage.googleapis.com/storage/v1/b/seek-assets-cdn/o?maxResults=3"

curl -s -o /dev/null -w "HTTP:%{http_code}" \
  "https://storage.googleapis.com/storage/v1/b/swayam-plus-prod-cdn/o?maxResults=3"
```

## Result

```
seek-assets-cdn: HTTP 200
swayam-plus-prod-cdn: HTTP 200
```

Both buckets still return object listings to anonymous requests. The same object names and structure as the original audit.

## Verdict

**EXISTS.** All tested buckets remain publicly listable. No changes since October 2026.
