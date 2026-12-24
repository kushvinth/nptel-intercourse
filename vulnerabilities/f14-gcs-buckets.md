# F14 - GCS Bucket Listing

**Severity:** HIGH
**Status (Dec 2026):** EXISTS
**145,820+ object names publicly listable**

## What it is

Google Cloud Storage buckets used by the NPTEL/SEEK/SWAYAM platform family return
full object listings to anonymous requests - no API key, no token, no signature.

## Which buckets

| Bucket | Listable | Readable | Contents |
|--------|----------|----------|----------|
| `seek-assets-cdn` | Yes | Yes | Platform source: 4,378 JS, 594 HTML, 723 CSS |
| `seek-cdn` | No (401) | Yes | Same + `.pyc` cache files; object reads open |
| `swayam-cdn` | Yes | No (403) | Names only, 97 MB |
| `seek-storage` | Yes | No (403) | 4 video objects, names only |
| `swayam-plus-prod-cdn` | Yes | Yes | Prod frontend, 475 MB |
| `swayam-plus-staging-cdn` | Yes | Yes | Staging frontend, 474 MB |
| `swayam-plus-dev-cdn` | Yes | Yes | Dev frontend, 476 MB |
| `iitm` | Yes | No (403) | Dataproc metainfo, 11.5 GB names only |

Other listable buckets belong to third parties (SurveyEngine, Teacher.CO.KE, etc.)

## Proof

```bash
# JSON API
curl 'https://storage.googleapis.com/storage/v1/b/seek-assets-cdn/o?maxResults=3'

# XML API
curl 'https://storage.googleapis.com/seek-assets-cdn/?max-keys=3'
```

Both return 200 with object listings.

## What you get

- Complete object tree: module names, environment separation (`prod`/`staging`/`dev`)
- File names reveal the API surface: `/m/allcourses`, `/m/mycourses`, `/m/course`, etc.
- Unreleased features in dev/staging builds
- `.pyc` cache files (Python bytecode)

## Why 145K+ objects matters

This isn't just "some files are public." It hands an attacker a free map of the whole platform:
1. A complete inventory of the platform's architecture
2. API endpoint names
3. Module names revealing feature areas
4. Timestamps showing when things were deployed

## Fix

Remove `allUsers` / `allAuthenticatedUsers` from the `publicAccessPrevention` ACL
on listable buckets, or set `publicAccessPrevention: enforced`.
