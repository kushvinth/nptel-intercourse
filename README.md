# NPTEL Exam Portal Pentest

A black-box pentest of `beta.nptel.ac.in` and the SWAYAM and SEEK platforms around it. Done in October 2026, rechecked in December 2026, now public.

For research and defensive use only. Everything here came from publicly reachable endpoints.

## The short version

17 findings. The worst one let anyone log in as any candidate using just their email address, and that's patched now (November 2026). But on the December recheck, 8 of the high-severity ones were still live: hall-ticket PDFs with real names and addresses served without login, 145K+ storage objects anyone can list, and a public list of 2,160 course-admin emails.

Each finding has its own folder with the full writeup, the exploit, the evidence, and where it stood at the recheck. If you want to see how they chain together, read [chain-of-attack.md](chain-of-attack.md) first.

## Findings

**Critical**

- [F2, account takeover via unverified Firebase tokens](f2-email-verified-gate/). The backend never checked `email_verified`, so an email was enough to become that user. Patched.

**High (still live)**

- [F1, open Firebase signup](findings/f1-open-signup/). No captcha, no rate limit, no verification. The way into the takeover chain.
- [F9, unauthenticated hall-ticket PDF](f9-unauthenticated-hallticket/). `/hallticket/<id>/` hands back a PDF with name, DOB, address, and exam centre, no login.
- [F13, email OTP login bypass](f13-otp-login/). Email plus a 6-digit code gets a full session, no password, and the code works from any browser.
- [F14, anonymous GCS bucket listing](f14-gcs-buckets/). 21 buckets list to anyone, and several are fully readable.
- [F15, course catalogue email leak](f15-course-catalogue/). An open API returns 2,160 course records, each with the admin's email.
- [F17, dev bucket JS injection](vulnerabilities/f17-dev-bucket-injection.md). Writable dev bucket serving frontend JS with no integrity check.
- [Residual infrastructure exposures](vulnerabilities/residual-infrastructure-exposures.md). Readable CDN buckets serve the SEEK and SWAYAM Plus front-end source, a listable bucket names a 2019 service-account key, and the IITM Dataproc bucket lists.
- F12 and F10. The IITM SEEK portal has the same flaw, and takeover persistence locks the real owner out. See [recheck/RECHECK.md](recheck/RECHECK.md).

## Where things are

- `chain-of-attack.md` is how the findings connect.
- Each finding has its own folder: readme, exploit, evidence, recheck.
- `vulnerabilities/` has the individual writeups.
- `exploits/` has the runnable scripts.
- `evidence/` has the hall tickets, marksheets, and captured records.
- `original-findings/` and `recheck/` are the October audit and the December recheck.
