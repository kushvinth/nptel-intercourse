# F15 - Recheck Results

**Date:** 2026-12-23  
**Status:** EXISTS  

## Test Performed

```bash
curl -s -o /dev/null -w "%{http_code} %{size_download}" \
  "https://swayam.gov.in/m/allcourses"
```

## Result

```
HTTP: 200
Size: 3,383,945 bytes
```

Parsed content:
- **2,160 courses** (down from 2,278 in October - some expired)
- All records carry `course_admin_email`
- First course: "Mission LiFE" (namespace: `nd2_ns_ugc26_ge19`)

## Verdict

**EXISTS.** Still fully open, still leaks 2,160 admin emails. No authentication required on `/m/allcourses`. The sibling endpoint `/m/mycourses` correctly returns 401.
