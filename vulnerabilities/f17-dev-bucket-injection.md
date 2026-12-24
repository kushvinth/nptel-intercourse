# F17 - Dev Bucket JS Injection

**Severity:** HIGH
**Status (Dec 2026):** EXISTS
**Dev bucket JS still served without SRI**

## What it is

The production SWAYAM SSO login page at `swayam-sso.swayam2.ac.in/signin` loads its
JavaScript assets from a **development** bucket (`swayam-py3-central-dev-cdn`) instead
of a production bucket. The files are world-readable. There is **no SRI `integrity=`
attribute** on any script tag.

## Proof

```bash
# The JS file exists and is readable
curl -I https://storage.googleapis.com/swayam-py3-central-dev-cdn/assets/fb-sso/js/signin_with_cloudflare.js
→ 200, 15,504 bytes
→ ETag: "98b88977e112baa3c6e9673164f46f9a"
→ Cache-Control: public, max-age=3600
```

## Changes since October

| Property | Oct 2026 | Dec 2026 |
|----------|----------|----------|
| Hash | `bacfc0fd...` | `030f9f39...` (content updated) |
| Generation | `1788218826308659` | `1796560007925632` |
| Cache | `no-cache, max-age=600` | `public, max-age=3600` (increased!) |

The content was updated and cache TTL increased from 10 minutes to 1 hour.

## Attack vector

1. Gain write access to the dev bucket (via dev CI, dev service account, or dev compromise)
2. Replace `signin_with_cloudflare.js` with malicious version
3. All production login page visitors load and execute the malicious JS
4. Before Firebase auth runs, before the Turnstile challenge fires

## Why it matters

- Dev bucket is writable by anyone with dev permissions (broader than prod)
- No SRI means the browser can't verify file integrity
- No prod/staging counterpart bucket exists - it's dev → production
- The JS runs before the authentication flow

## Fix

1. Serve production assets from a production bucket
2. Add SRI `integrity=` attributes to all script/stylesheet tags
3. Set `publicAccessPrevention: enforced` on the dev bucket
