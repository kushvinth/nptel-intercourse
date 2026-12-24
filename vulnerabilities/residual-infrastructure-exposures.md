# Residual Infrastructure Exposures

**Severity:** HIGH (mixed)  
**Status (Dec 2026):** EXISTS  
**Rechecked:** 2026-12-23  

The leftover infrastructure findings from the October writeup, outside the numbered application bugs. All checked again on 2026-12-23.

## 1. SEEK and SWAYAM Plus front-end source is world-readable

`seek-assets-cdn`, `seek-cdn` and all three `swayam-plus-{dev,prod,staging}-cdn` buckets serve their objects anonymously.

```bash
curl -s -o /dev/null -w '%{http_code} %{size_download}\n' \
  https://storage.googleapis.com/seek-assets-cdn/assets/css/main.css
# 200 18215

curl -s -o /dev/null -w '%{http_code} %{size_download}\n' \
  https://storage.googleapis.com/swayam-plus-prod-cdn/assets/css/main.css
# 200 21763
```

- October mirror: 100,135 objects (6.08 GB, media-free), 5,898 code objects reviewed line by line. No server code, no credentials, no client-side auth decision to bypass. The front-end source still leaks the whole API surface.
- Change since October: `seek-cdn` anonymous listing now returns 401 (XML 403). Object reads still return 200, and `seek-assets-cdn` still lists (200).
- `swayam-plus-prod-cdn`, `swayam-plus-staging-cdn` and `swayam-plus-dev-cdn` still list (200) and serve objects (200).

## 2. Public-by-ACL service-account key filename in `swayam-cdn`

`swayam-cdn` lists anonymously and includes:

```bash
curl -s 'https://storage.googleapis.com/storage/v1/b/swayam-cdn/o?prefix=modules/nptel/service_secret.pem'
# name:        modules/nptel/service_secret.pem
# size:        1704
# md5Hash:     kCtu6o9urop5ROOXjlWv1A==
# timeCreated: 2019-04-02T10:10:51.855Z
```

The object read still returns 403 (`UserProjectAccountProblem`, the owning project's billing is disabled), so the key is not downloadable. The object is public by ACL and would become world-readable the moment billing is restored.

## 3. IITM Dataproc metainfo bucket lists anonymously

```bash
curl -s 'https://storage.googleapis.com/storage/v1/b/iitm/o'
# 6 objects:
# google-cloud-dataproc-metainfo/<uuid>/cluster-01c8-{m,w-0,w-1}/dataproc-startup-script_output
# cluster.properties
# parking_tickets.csv
# yelp_train.json
```

Object reads return 403. The names still expose the cluster, its config surface, and 11.5 GB of Kaggle-derived data.

## Fix

- Set uniform bucket-level access and `publicAccessPrevention: enforced` across the estate; remove `allUsers` and `allAuthenticatedUsers`.
- Delete `modules/nptel/service_secret.pem` and rotate the 2019 service-account key regardless of the current 403.
- Front public CDN assets with signed URLs or an authenticated origin.
