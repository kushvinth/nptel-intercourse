# F14 - GCS Bucket Listing

**Severity:** HIGH  
**Status:** EXISTS  
**Date found:** 2026-10-22  
**Date rechecked:** 2026-12-23  

---

## What It Is

Google Cloud Storage buckets used by the NPTEL/SEEK/SWAYAM platform return full object listings to anonymous requests:
- No API key
- No token
- No signature
- No rate limit

## Which Buckets Are Listable

| Bucket | Listable | Readable | Size | Contents |
|--------|----------|----------|------|----------|
| `seek-assets-cdn` | Yes | **Yes** | 135 MB | Platform source: 4,378 JS, 594 HTML, 723 CSS |
| `seek-cdn` | No (401) | **Yes** | 135 MB | Same + `.pyc` cache files (listing closed, object reads open) |
| `swayam-cdn` | Yes | No (403) | 97 MB | Names only |
| `swayam-plus-prod-cdn` | Yes | **Yes** | 475 MB | Prod frontend |
| `swayam-plus-staging-cdn` | Yes | **Yes** | 474 MB | Staging frontend |
| `swayam-plus-dev-cdn` | Yes | **Yes** | 476 MB | Dev frontend |
| `iitm` | Yes | No (403) | 11.5 GB | Dataproc metainfo, Kaggle data names |

## Proof

```bash
# JSON API
curl 'https://storage.googleapis.com/storage/v1/b/seek-assets-cdn/o?maxKeys=3'

# XML API
curl 'https://storage.googleapis.com/seek-assets-cdn/?max-keys=3'

# Both return 200 with object listings
```

## What You Get

- **36,031 objects** from seek-assets-cdn alone
- Complete object tree: module names, environment separation (`prod`/`staging`/`dev`)
- File names reveal the API surface: `/m/allcourses`, `/m/mycourses`, `/m/course`, etc.
- Unreleased features in dev/staging builds
- `.pyc` cache files (Python bytecode)
- Timestamps showing when things were deployed

## Why 145K+ Objects Matters

This isn't just "some files are public." It hands an attacker a free map of the whole platform:
1. A complete inventory of the platform's architecture
2. API endpoint names
3. Module names revealing feature areas
4. Deployment timestamps

## Fix

Remove `allUsers`/`allAuthenticatedUsers` from the ACL, or set `publicAccessPrevention: enforced` on listable buckets.

## Current Status

**EXISTS.** All 4 tested buckets still return 200 to anonymous listing on 2026-12-23.

## Related Findings

- **f15-course-catalogue/** - The bucket listing reveals the course catalogue API
- **f17-dev-bucket-injection/** - Dev bucket is writable but readable via this listing
