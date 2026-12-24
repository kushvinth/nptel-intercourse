# F15 - SWAYAM Course Catalogue Leakage

**Severity:** HIGH
**Status (Dec 2026):** EXISTS
**2,160 course admin emails still public**

## What it is

The SWAYAM mobile API endpoint `GET /m/allcourses` returns **2,160 course records**
with no authentication. Each record includes `course_admin_email` - a complete
machine-readable roster of course owners on a government education platform.

## Proof

```bash
curl https://swayam.gov.in/m/allcourses
→ 200, 3,383,945 bytes (3.3MB JSON)
```

## What's in it

Each course record includes:
- `namespace` - the course identifier used by the SEEK admin API
- `slug`, `title`, `locale`
- `category`, `departments`, `credits`, `weeks`, `semester`
- `start_date`, `end_date`, `exam_date`
- `course_admin_email` - format: `<code>@swayam2.ac.in`
- `instructor_institute` - e.g., "IIT Kharagpur", "IIT Madras"
- `explorer_instructor_name`

469 institutes represented. IIT Kharagpur is largest with 223 courses.

## Why it matters

- **2,160 admin emails** on a government education platform = ready-made phishing/BEC target list
- The `namespace` field is the key the SEEK admin API uses (F12) - so this is the
  "missing half" of the SEEK admin API exploit (F12 needs a real course namespace)
- Course count dropped from 2,278 (Oct) to 2,160 (Dec) - some expired

## How to parse

```bash
curl -s 'https://swayam.gov.in/m/allcourses' | python3 -c "
import sys, json
data = json.loads(sys.stdin.read())
for course in data.get('payload', {}).get('course_list', []):
    print(f\"{course.get('title')}: {course.get('course_admin_email')}\")
"
```

## Fix

Gate the `/m/allcourses` endpoint behind authentication, or at minimum
require a valid Firebase token. The sibling endpoint `/m/mycourses` already
correctly returns 401 for unauthenticated users.
