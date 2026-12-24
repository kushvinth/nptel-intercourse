# F15 - SWAYAM Course Catalogue Leakage

**Severity:** HIGH  
**Status:** EXISTS  
**Date found:** 2026-10-22  
**Date rechecked:** 2026-12-23  

---

## What It Is

The SWAYAM mobile API endpoint `GET /m/allcourses` returns **2,160 course records** with no authentication. Each record includes `course_admin_email` - a complete machine-readable roster of course owners on a government education platform.

## Proof

```bash
curl https://swayam.gov.in/m/allcourses
→ 200, 3,383,945 bytes (3.3MB JSON)
```

## What's In It

Each course record includes:
- `namespace` - the course identifier used by the SEEK admin API
- `slug`, `title`, `locale`
- `category`, `departments`, `credits`, `weeks`, `semester`
- `start_date`, `end_date`, `exam_date`
- `course_admin_email` - format: `<code>@swayam2.ac.in`
- `instructor_institute` - e.g., "IIT Kharagpur", "IIT Madras"

469 institutes represented. IIT Kharagpur largest (223 courses). IIT Madras (112).

## Why It Matters

- **2,160 admin emails** on a government education platform = ready-made phishing/BEC target list
- The `namespace` is the key the SEEK admin API uses (f12-SEEK-portal/) - the missing half of that exploit
- Course count dropped from 2,278 (Oct) to 2,160 (Dec) - some expired

## How to Parse

```bash
curl -s 'https://swayam.gov.in/m/allcourses' | python3 -c "
import sys, json
data = json.loads(sys.stdin.read())
for c in data['payload']['course_list']:
    print(f'{c.get(\"title\")}: {c.get(\"course_admin_email\")}')
"
```

## Fix

Gate `/m/allcourses` behind authentication, or require a valid Firebase token. The sibling endpoint `/m/mycourses` already correctly returns 401.

## Current Status

**EXISTS.** 2,160 courses with admin emails still public on 2026-12-23.

## Related Findings

- **f14-gcs-buckets/** - Bucket listing reveals the same API surface
- **f12-SEEK-portal/** - The namespace is the key for the SEEK admin API
