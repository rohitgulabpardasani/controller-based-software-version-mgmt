"""
Catalyst Center SWIM automation with Dry-Run & Host Filtering

- Works end-to-end on writable (reservable/production) Catalyst Center
- On read-only (Always-On), or when --dry-run is set:
    * prints plan
    * writes upgrade_plan.csv
    * writes runbook.md

New:
  --dry-run                  Force artifact-only mode, never call write APIs
  --filter-hostname <regex>  Only include devices whose hostname matches regex
"""

import os
import re
import csv
import time
import argparse
import requests
from datetime import datetime, timedelta

# ---------------------- Candidate hosts & config ------------------------------
CANDIDATE_BASES = [
    os.getenv("CCC_BASE", "").strip() or None,
    "https://sandboxdnac.cisco.com",   # primary AO
    "https://sandboxdnac2.cisco.com",  # alternate AO
]
CANDIDATE_BASES = [b for i, b in enumerate(CANDIDATE_BASES) if b and b not in CANDIDATE_BASES[:i]]

CCC_USER = os.getenv("CCC_USER", "devnetuser")
CCC_PASS = os.getenv("CCC_PASS", "Cisco123!")

# Target image / platform (example: Catalyst 9300)
IMAGE_NAME = os.getenv("IMAGE_NAME", "cat9k_iosxe.17.12.02.SPA.bin")
IMAGE_URL  = os.getenv("IMAGE_URL",  "https://example.com/images/cat9k_iosxe.17.12.02.SPA.bin")
DEVICE_FAMILY = os.getenv("DEVICE_FAMILY", "Switches and Hubs")
PLATFORM_ID   = os.getenv("PLATFORM_ID", "C9300-24T")
VERSION       = os.getenv("TARGET_VERSION", "17.12.2")
SITE_HIERARCHY = os.getenv("SITE_HIERARCHY", "")

# Maintenance window (UTC)
MAINT_START_MIN_FROM_NOW = int(os.getenv("MAINT_START_MIN_FROM_NOW", "60"))
MAINT_DURATION_MIN       = int(os.getenv("MAINT_DURATION_MIN", "60"))

requests.packages.urllib3.disable_warnings()
READ_ONLY = False   # flips to True if a 403 occurs

# ---------------------- Args ---------------------------------------------------
def parse_args():
    p = argparse.ArgumentParser(description="Catalyst Center SWIM automation")
    p.add_argument("--dry-run", action="store_true",
                   help="Do not call write APIs; produce artifacts only")
    p.add_argument("--filter-hostname", default="",
                   help="Regex to select a subset of devices by hostname (e.g. 'sw1|sw2')")
    return p.parse_args()

# ---------------------- HTTP helpers ------------------------------------------
def token(base):
    r = requests.post(f"{base}/dna/system/api/v1/auth/token",
                      auth=(CCC_USER, CCC_PASS), verify=False, timeout=20)
    r.raise_for_status()
    return r.json()["Token"]

def h(tok):
    return {"X-Auth-Token": tok, "Content-Type": "application/json"}

def _raise_or_403(msg, resp, dry_run=False):
    global READ_ONLY
    if resp.status_code == 403:
        READ_ONLY = True
        print(f"⚠️  READ-ONLY: {msg} is forbidden on this sandbox (HTTP 403). Skipping.")
        return False
    if dry_run:
        # In dry-run we shouldn't even be here, but guard anyway.
        print(f"ℹ️  DRY-RUN: Skipped {msg}")
        return False
    resp.raise_for_status()
    return True

# ---------------------- Inventory & Images ------------------------------------
def get_device_count(base, tok):
    r = requests.get(f"{base}/dna/intent/api/v1/network-device/count",
                     headers=h(tok), verify=False, timeout=20)
    if r.status_code == 404:
        devs = get_devices(base, tok)
        return len(devs)
    r.raise_for_status()
    data = r.json()
    return data.get("response") if isinstance(data.get("response"), int) else data.get("count", 0)

def get_devices(base, tok):
    r = requests.get(f"{base}/dna/intent/api/v1/network-device",
                     headers=h(tok), verify=False, timeout=30)
    r.raise_for_status()
    return r.json().get("response", [])

def get_images(base, tok, family=None):
    params = {"family": family} if family else None
    r = requests.get(f"{base}/dna/intent/api/v1/image/importation",
                     headers=h(tok), params=params, verify=False, timeout=30)
    r.raise_for_status()
    body = r.json()
    return body.get("response", body if isinstance(body, list) else [])

def import_image_from_url(base, tok, image_url, dry_run=False):
    if dry_run:
        print("ℹ️  DRY-RUN: Skipping image import.")
        return None
    url = f"{base}/dna/intent/api/v1/image/importation/source/url"
    payload = {"sourceURL": image_url}
    r = requests.post(url, json=payload, headers=h(tok), verify=False, timeout=60)
    if not _raise_or_403("Image import", r, dry_run):
        return None
    return r.json()

# ---------------------- SWIM operations ---------------------------------------
def ensure_golden(base, tok, device_family, platform_id, version, dry_run=False):
    if dry_run:
        print("ℹ️  DRY-RUN: Skipping set golden image.")
        return None
    payload = [{
        "deviceFamilyIdentifier": device_family,
        "platformId": [platform_id],
        "imageVersion": version
    }]
    r = requests.put(f"{base}/dna/intent/api/v1/image/golden",
                     json=payload, headers=h(tok), verify=False, timeout=30)
    if r.status_code == 405:
        r = requests.post(f"{base}/dna/intent/api/v1/image/golden",
                          json=payload, headers=h(tok), verify=False, timeout=30)
    if not _raise_or_403("Set Golden Image", r, dry_run):
        return None
    return r.json()

def run_image_compliance(base, tok, dry_run=False):
    if dry_run:
        print("ℹ️  DRY-RUN: Skipping compliance run.")
        return None
    r = requests.post(f"{base}/dna/intent/api/v1/compliance",
                      headers=h(tok), verify=False, timeout=30)
    if r.status_code in (200, 202):
        return r.json()
    if not _raise_or_403("Run Compliance", r, dry_run):
        return None
    return r.json()

def distribute_image(base, tok, image_name, site=None, device_ids=None, dry_run=False):
    if dry_run:
        print("ℹ️  DRY-RUN: Skipping image distribution.")
        return None
    target = {}
    if site: target["siteNameHierarchy"] = site
    if device_ids: target["deviceUuid"] = device_ids
    payload = {"imageName": image_name, "distributeTo": [target]}
    r = requests.post(f"{base}/dna/intent/api/v1/image/distribution",
                      json=payload, headers=h(tok), verify=False, timeout=60)
    if not _raise_or_403("Distribute Image", r, dry_run):
        return None
    return r.json()

def schedule_activation(base, tok, image_name, device_ids, start_dt, duration_min, dry_run=False):
    if dry_run:
        print("ℹ️  DRY-RUN: Skipping activation scheduling.")
        return None
    payload = {
        "imageName": image_name,
        "deviceUuid": device_ids,
        "scheduleValidate": True,
        "activateLowerImageVersion": False,
        "distributeIfNeeded": False,
        "maintenanceWindow": {
            "scheduleType": "SCHEDULE",
            "scheduleStartTime": int(start_dt.timestamp()*1000),
            "scheduleDuration": duration_min
        },
        "additionalParameters": {
            "upgradeOptions": {
                "enablePreUpgradeReboot": False,
                "preUpgradeChecks": True,
                "postUpgradeChecks": True
            }
        }
    }
    r = requests.post(f"{base}/dna/intent/api/v1/image/activation",
                      json=payload, headers=h(tok), verify=False, timeout=60)
    if not _raise_or_403("Schedule Activation", r, dry_run):
        return None
    return r.json()

# ---------------------- Tasks --------------------------------------------------
def get_task(base, tok, task_id):
    r = requests.get(f"{base}/dna/intent/api/v1/task/{task_id}",
                     headers=h(tok), verify=False, timeout=20)
    r.raise_for_status()
    return r.json()["response"]

def wait_task(base, tok, task_id, timeout_sec=900, interval=5):
    t0 = time.time()
    while time.time() - t0 < timeout_sec:
        resp = get_task(base, tok, task_id)
        if resp.get("isError") or "failure" in (resp.get("progress","").lower()):
            raise RuntimeError(f"Task {task_id} error: {resp}")
        if resp.get("endTime"):
            return resp
        time.sleep(interval)
    raise TimeoutError(f"Task {task_id} not finished in time")

# ---------------------- Local helpers -----------------------------------------
def locally_noncompliant_devices(devices, target_version, hn_regex=""):
    filtered = []
    r = re.compile(hn_regex) if hn_regex else None
    for d in devices:
        hn_ok = (r.search(d.get("hostname","")) is not None) if r else True
        ver = d.get("softwareVersion") or ""
        if hn_ok and ver and target_version not in ver:
            filtered.append(d)
    return filtered

def choose_working_base():
    first_ok = None
    for base in CANDIDATE_BASES:
        try:
            tok = token(base)
            try:
                count = get_device_count(base, tok)
            except Exception:
                count = None
            print(f"Probed {base}: device_count={count if count is not None else 'unknown'}")
            if first_ok is None:
                first_ok = (base, tok, count)
            if isinstance(count, int) and count > 0:
                return base, tok
        except Exception as e:
            print(f"Probe failed for {base}: {e}")
            continue
    if first_ok:
        return first_ok[0], first_ok[1]
    raise SystemExit("No candidate Catalyst Center hosts are reachable/authenticating.")

def write_upgrade_csv(path, devices, target_version):
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["hostname","platformId","deviceId","currentVersion","targetVersion"])
        for d in devices:
            w.writerow([
                d.get("hostname",""),
                d.get("platformId",""),
                d.get("id",""),
                d.get("softwareVersion",""),
                target_version
            ])

def write_runbook_md(path, base, image_name, version, site_hierarchy, targets, start_dt, duration_min):
    lines = []
    lines.append(f"# SWIM Upgrade Runbook\n")
    lines.append(f"**Controller:** {base}")
    lines.append(f"**Target Image:** {image_name}")
    lines.append(f"**Target Version:** {version}")
    if site_hierarchy:
        lines.append(f"**Scope (site):** {site_hierarchy}")
    lines.append(f"**Window (UTC):** {start_dt.isoformat()} for {duration_min} min\n")
    lines.append("## Devices to Upgrade")
    for d in targets:
        lines.append(f"- {d.get('hostname','?')} ({d.get('platformId','?')}) "
                     f"current={d.get('softwareVersion','?')} id={d.get('id','?')}")
    lines.append("\n## Steps (Controller-Based)")
    lines.append("1. Import image to repository (if not present).")
    lines.append("2. Set/confirm Golden Image policy for the platform.")
    lines.append("3. Run software compliance.")
    lines.append("4. Distribute image to devices/site.")
    lines.append("5. Schedule Activation in the maintenance window with pre/post checks.")
    lines.append("6. Monitor tasks and verify post-upgrade compliance.\n")
    lines.append("## Rollback")
    lines.append("- Re-activate previous image from repository or use device boot variables.\n")
    with open(path, "w") as f:
        f.write("\n".join(lines))

# ---------------------- Main ---------------------------------------------------
if __name__ == "__main__":
    args = parse_args()
    base, tok = choose_working_base()
    print(f"Using Catalyst Center base: {base}")

    devices = get_devices(base, tok)
    print(f"Inventory devices: {len(devices)}")
    for d in devices[:10]:
        print(f" - {d.get('hostname','?')} ({d.get('platformId','?')}), ver={d.get('softwareVersion','?')}")

    if len(devices) == 0:
        print("ℹ️  This instance has zero devices. Discover devices or use a reservable sandbox.")
        exit(0)

    repo = get_images(base, tok)
    print(f"Repository images: {len(repo)}")

    if not any(i.get("name") == IMAGE_NAME for i in repo):
        print(f"Importing image {IMAGE_NAME} ...")
        import_image_from_url(base, tok, IMAGE_URL, dry_run=args.dry_run)

    print("Setting/Ensuring Golden Image policy ...")
    ensure_golden(base, tok, DEVICE_FAMILY, PLATFORM_ID, VERSION, dry_run=args.dry_run)

    print("Running Compliance evaluation ...")
    run_image_compliance(base, tok, dry_run=args.dry_run)

    noncomp = locally_noncompliant_devices(devices, VERSION, hn_regex=args.filter_hostname)
    if not noncomp:
        print("✅ All devices appear compliant with target version.")
        exit(0)

    print(f"Non-compliant devices found: {len(noncomp)}")
    for d in noncomp:
        print(f" - {d.get('hostname','?')} ({d.get('platformId','?')}), ver={d.get('softwareVersion','?')}")

    target_ids = [d["id"] for d in noncomp]
    print("Distributing image to targets ...")
    distribute_image(base, tok, IMAGE_NAME,
                     site=SITE_HIERARCHY or None,
                     device_ids=None if SITE_HIERARCHY else target_ids,
                     dry_run=args.dry_run)

    start = datetime.utcnow() + timedelta(minutes=MAINT_START_MIN_FROM_NOW)
    print(f"Scheduling activation at {start.isoformat()}Z for {len(target_ids)} device(s) ...")
    schedule_activation(base, tok, IMAGE_NAME, target_ids, start, MAINT_DURATION_MIN, dry_run=args.dry_run)

    # Emit artifacts if we were read-only or user requested dry-run
    if READ_ONLY or args.dry_run:
        print("📝 Writing dry-run artifacts locally.")
        csv_path = os.path.abspath("upgrade_plan.csv")
        md_path  = os.path.abspath("runbook.md")
        write_upgrade_csv(csv_path, noncomp, VERSION)
        write_runbook_md(md_path, base, IMAGE_NAME, VERSION, SITE_HIERARCHY, noncomp, start, MAINT_DURATION_MIN)
        print(f" - Plan CSV: {csv_path}")
        print(f" - Runbook : {md_path}")
        if READ_ONLY:
            print("Use a reservable/writable Catalyst Center to execute these steps for real.")

