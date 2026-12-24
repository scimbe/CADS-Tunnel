#!/usr/bin/env python3
"""Scenario 9: backup, empty machine, restore, the old owner machine comes back."""
import sys; sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
from flow import *
base()
tid = TOPO["id"]
rc, out = ct("owner", "topology", "backup", "--file", "/run/lab/escrow/backup-2.bin", "--show-code", check=True)
code = re.search(r"^\s+([a-z0-9]{5}(?:-[a-z0-9]{5}){5})\s*$", out, re.M).group(1)
env = {"CT_TOPOLOGY_BACKUP_PASSPHRASE": code}
rc_chk, o_chk = ct("c", "topology", "backup", "check", "--file", "/run/lab/escrow/backup-2.bin", env=env)
# a wrong code that is NOT a format error: the recovery code of a second backup of the same owner (well-formed, with a valid check, but it does not open backup-2)
rc3, out3 = ct("owner", "topology", "backup", "--file", "/run/lab/escrow/backup-3.bin", "--show-code", check=True)
wrong = re.search(r"^\s+([a-z0-9]{5}(?:-[a-z0-9]{5}){5})\s*$", out3, re.M).group(1)
assert wrong != code, "the wrong code must differ from the real one"
rc_bad, o_bad = ct("c", "topology", "backup", "check", "--file", "/run/lab/escrow/backup-2.bin", env={"CT_TOPOLOGY_BACKUP_PASSPHRASE": wrong})
t0 = now()
rc_r, o_r = ct("c", "topology", "backup", "--restore", "--file", "/run/lab/escrow/backup-2.bin", "--url", "http://127.0.0.1:8081", env=env)   # c is the empty machine
rc_rec, o_rec = ct("c", "topology", "keeper", "recover", env=owner_env())
t_recover = now() - t0
_, st_c = ct("c", "topology", "keeper", "status")
# the old owner machine comes back and tries to go on
rc_old, o_old = plan_approve({**TOPO_FILE, "name": "demo-old-owner"}, name="old.json")
_, st_old = ct("owner", "topology", "keeper", "status")
# the nodes still serve, and the new owner machine can carry on
web = curl_via("a", "http://127.0.0.1:18080/")
rc_new, o_new = plan_approve({**TOPO_FILE, "name": "demo-new-owner"}, machine="c", name="new.json")
web2 = wait_for(lambda: curl_via("a", "http://127.0.0.1:18080/").startswith("200"), 60, 1)
not_format = not re.search(r"not a recovery code|check what was typed|format|malformed|checksum", o_bad, re.I)    # refused for being the wrong code, not for its shape
ok = rc_chk == 0 and rc_bad != 0 and not_format and rc_r == 0 and rc_rec == 0 and rc_old != 0 and rc_new == 0 and web.startswith("200")
record("s09", result="PASS" if ok else "FAIL", wrong_code_said=o_bad.strip()[:200], wrong_code_differs=wrong != code, wrong_code_refused_for_shape=not not_format, check_with_code=o_chk.strip()[:100], check_with_wrong_code_rc=rc_bad, restore=o_r.strip()[:140],
       recover=o_rec.strip()[:100], seconds_restore_to_recovered=round(t_recover, 1), status_new_owner=st_c.strip(),
       old_owner_approve_rc=rc_old, old_owner_said=o_old.strip().splitlines()[-1][:200], old_owner_status=st_old.strip(),
       service_during=web, new_owner_approve_rc=rc_new, new_owner_said=o_new.strip().splitlines()[-1][:100])
