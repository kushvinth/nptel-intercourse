# Vulnerability Map: NPTEL

Generated: 2026-12-23
Scope: NPTEL (exposure and access control)

---

## 1. NPTEL Exposure and Access Control

**Codebase:** `/hacking/harness/nptel/`
**Status:** Evidence collected, verification passed

### Probes & Oracles (`raw/probes/`)

| Category | Files | Description |
|----------|-------|-------------|
| Route sweeps | `api2-routes-recheck.json`, `api2-sweep-final.json`, `auth-sweep-final.json`, `endpoint-sweep-beta.json`, `swoyam-route-sweep.json`, `auth-routes-authd.json` | HTTP route enumeration across NPTEL APIs |
| Oracle testing | `detail-scope-oracle.json`, `param-scope-oracle.json`, `otp-request-oracle.json`, `otp-status-oracle.json`, `otp-verify-throttle.json`, `provider-oracle.json`, `swayam-signin-oracle.json`, `swayam-createauthuri.json`, `b2c-oracle-recheck.json`, `b2c-legacy-oracle.json` | Information disclosure / timing oracle results |
| IDOR | `idor-hallticket/` | Hall ticket PDF accessible via predictable ID |
| Student targeting | `student-targets.txt`, `students/`, `all-emails-cold.csv/txt` | Harvested student identities |
| Sibling hosts | `sibling-hosts/` | Subdomain enumeration results |
| Firebase | `firebase-config/`, `identity-cleanup-round3.json`, `identitytoolkit-v3.json` | Firebase configuration & Identity Toolkit endpoints |
| SSO/chain | `sso-supply-chain/` | Single sign-on trust chain analysis |
| Verification | `VERIFICATION.md` | 87 checks, 87 PASS, 0 FAIL |

### Fingerprint (`raw/fingerprint/`)

| File | Description |
|------|-------------|
| `site_base.css`, `site_forms.css`, `site_responsive.css` | CSS fingerprints |
| `site_core.js`, `site_theme.js`, `site_nav_sidebar.js`, `site_widgets.css` | JS/CSS asset fingerprints |

### Storage Buckets (`raw/storage/`)

**Exposure inventory (21 buckets, 145,820 objects, ~110 GB):**

| Bucket | Objects | PII-suspect | Notes |
|--------|--------:|------------|-------|
| `explore-assets` | 33,252 | 15 (305 MB) | Cloud SQL exports (`pg_dump`, CSV) - third-party SurveyEngine tenant |
| `cb-assets` | 3,986 | 56 (15 MB) | Audio/video media |
| `explore-prod` | 11,533 | 132 (4 MB) | Platform JS/assets |
| `seek-cdn` / `seek-assets-cdn` | 36,032 each | 5 each | Platform source code (byte-identical twins) |
| `swayam-plus-*` (dev/prod/staging) | ~5,150 each | 3 each | CDN assets |
| `swayam-cdn` | 6,212 | 6 | CDN |
| `exam-assets` | 314 | 0 | Exam PDFs |
| `scorm-*` | 2,850 | 0 | SCORM files |
| `iitm` | 6 | 0 | Dataproc metainfo (unreadable - 403) |

**No candidate PII found in buckets.** The 145,820 object names matched against candidate vocabulary (`student`, `enrol`, `hallticket`, `marksheet`, `.sql`, `dump`, `export`) - zero candidate records. PII is served via the Django database through the authentication defect.

### Sibling Hosts (`raw/siblings/`)

| File | Host |
|------|------|
| `certgen-staging-web-*.run.app.html` | `certgen-staging-web-140256174016.asia-south1.run.app` |
| `nptel-site-dev-*.html` | `nptel-site-dev-rdqeg6hg7q-el.a.run.app` |
| `nptel-site-prod-*.html` | `nptel-site-prod-535228143222.asia-south1.run.app` |
| `gmail-ui-471-*.html` | `gmail-ui-471---nptel-rearch-rdqeg6hg7q-el.a.run.app` |

### Firebase & IAM (`raw/transcripts/`)

23 JSON files covering: Firestore, Realtime DB, Cloud Storage, IAM, Secret Manager, Hosting, Tenant config (NPTEL + Swayam), CRM, batch delete, custom tokens, host configuration.

### Harvest (`raw/harvest/`)

| Item | Description |
|------|-------------|
| `c1-c7.pdf`, `d1-d8.pdf` | Harvested documents (certificates, transcripts, hall tickets) |
| `college_ids.txt` | Extracted college identifiers |
| `nptel-local-chapters.csv/json` | Local chapter directory |
| `lc_emails.txt`, `lc_spoc.txt` | Local chapter contacts |
| `harvest2.txt` | Additional harvest data |

### Evidence (`nptel/evidence/`)

| Victim | Files |
|--------|-------|
| `victim-<redacted>/` (<redacted>) | Profile, enrollments, certificates, hall ticket, marksheet, analytics, LC applications - **full student profile** |
| `idor-hallticket/` | `HT-XXXX-XXXX-XXXX.pdf` - hall ticket accessible via predictable ID |

### Verification Results (`raw/probes/VERIFICATION.md`)

**4 targets with populated records, 87 checks, 87 PASS, 0 FAIL**

- **Self-consistency:** 15 checks - identity fields match across profile/marksheet/hall ticket
- **Freshness:** 15 checks - live re-fetch identical to on-disk capture
- **Negative control:** 12 checks - no PII accessible without session
- **Published-rule consistency:** 45 checks - pass/fail logic matches NPTEL's own criterion (assign >= 40 AND final >= 40)

---


## Summary

| Target | High | Medium | Low | Info | Total |
|--------|------|--------|-----|------|-------|
| **NPTEL** | - | - | - | - | **Evidence collected, verified** |
