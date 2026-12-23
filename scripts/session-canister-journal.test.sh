#!/usr/bin/env bash
#
# Tests for scripts/session-canister-journal.py, the admin journal's durable
# copy, and for the journal job of deploy-session-canister.yml that runs it.
#
# The journal is what a snapshot load replays (runbook 8.10, step 2), and its
# failures are quiet: an attempt left out, an argument cut short, an entry
# counted twice or in the wrong order, a revocation classed as skippable, or
# a journal job that could reach the controller key. Each case pins one of
# those down.
#
# Offline and deterministic: the script runs with --fixtures, which answers
# the REST API from files this suite writes (a world of runs, jobs, logs and
# artifacts shaped like the real ones; the logs are excerpts of real apply
# jobs) and keeps the issues and comments it writes in a state file.
#
# Usage: session-canister-journal.test.sh
# Exit:  0 all pass, 1 some failed.

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
SCRIPT="$HERE/session-canister-journal.py"
WORKFLOW="$ROOT/.github/workflows/deploy-session-canister.yml"
CHECK_WORKFLOW="$ROOT/.github/workflows/session-canister-journal-check.yml"
for f in "$SCRIPT" "$WORKFLOW" "$CHECK_WORKFLOW"; do
  [ -f "$f" ] || { echo "cannot find $f" >&2; exit 1; }
done
command -v python3 >/dev/null || { echo "these tests need python3" >&2; exit 1; }

pass=0; fail=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
T_SNAP=2026-12-01T12:00:00Z

# ------------------------------------------------------------- the world ---
# Writes the fixtures of one world into the directory given: the runs of the
# workflow (two pages of them), each attempt's jobs and steps, its approvals,
# its record artifact or its log. See the table at the end for what each run
# stands for.
cat >"$tmp/world.py" <<'PY'
import io, json, os, re, sys, zipfile

root = sys.argv[1]
os.makedirs(root, exist_ok=True)
R = "repos/o/r/actions"

def name(path):
    return os.path.join(root, re.sub(r"[^A-Za-z0-9._-]", "_", path))

def put(path, obj):
    with open(name(path) + ".json", "w") as f:
        json.dump(obj, f)

def put_raw(path, data):
    with open(name(path), "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())

CID = "cp5ue-waaaa-aaaah-awiaq-cai"
MOD = "23bf0ad4c93fc6a2d686e16e29ef9e4673d3831a6e93a0d440c07bd0a7e8977e"
OLD = "a" * 64
COMMIT = "6db3f006be89f4b822e39de279d6fc1a45630e7a"
APPLY_STEPS = ["Set up job", "Checkout", "Install icp", "Fetch the verified release files",
               "Record the request", "Load the controller identity", "Deploy", "Admin call",
               "Remove the controller identity", "Hand the record to the journal", "Complete job"]
runs = []
art_id = [500]
job_id = [9000]

def steps(mode, upto, lost=False):
    out = []
    for i, s in enumerate(APPLY_STEPS):
        st = {"name": s, "number": i + 1, "status": "completed", "conclusion": "success"}
        if (s == "Deploy" and mode != "deploy") or (s == "Admin call" and mode != "admin"):
            st["conclusion"] = "skipped"
        if upto is not None and APPLY_STEPS.index(s) > APPLY_STEPS.index(upto):
            st.update(status="queued" if lost else "completed", conclusion=None if lost else "skipped")
        if lost and s == upto:
            st.update(status="in_progress", conclusion=None)
        out.append(st)
    return out

def run(rid, target, mode, *, title_arg=None, tag="v0.20.0", method=None, attempts, created,
        status="completed"):
    title = f"{target}: deploy {tag}" if mode == "deploy" else f"{target}: {method} {title_arg}"
    r = {"id": rid, "run_attempt": len(attempts), "status": status, "conclusion": "success",
         "created_at": created, "updated_at": attempts[-1].get("started", created),
         "display_title": title, "html_url": f"https://github.com/o/r/actions/runs/{rid}",
         "head_branch": "main", "head_sha": COMMIT, "path": ".github/workflows/deploy-session-canister.yml",
         "triggering_actor": {"login": "operator"}}
    runs.append(r)
    put(f"{R}/runs/{rid}", r)
    put(f"{R}/runs/{rid}/approvals", [{"user": {"login": "reviewer"}, "state": "approved"}])
    for k, a in enumerate(attempts, 1):
        put(f"{R}/runs/{rid}/attempts/{k}", dict(r, run_attempt=k, conclusion=a.get("conclusion", "success"),
                                                  triggering_actor={"login": a.get("actor", "operator")}))
        jobs = [{"id": job_id[0], "name": f"Verify {tag}", "status": "completed",
                 "conclusion": "failure" if a.get("release_fails") else "success",
                 "started_at": created, "steps": []}]
        job_id[0] += 1
        if not a.get("release_fails"):
            lost = a.get("lost", False)
            j = {"id": job_id[0], "run_attempt": k, "name": f"{mode} on {target}", "status": "in_progress" if a.get("running") else "completed",
                 "conclusion": "failure" if lost else a.get("conclusion", "success"),
                 "started_at": a["started"], "completed_at": a["started"],
                 "steps": steps(mode, a.get("upto"), lost)}
            job_id[0] += 1
            jobs.append(j)
            if "log" in a:
                put_raw(f"{R}/jobs/{j['id']}/logs", a["log"])
        jobs.append({"id": job_id[0], "name": "Journal", "status": "completed", "conclusion": "success",
                     "started_at": a.get("started", created), "steps": []})
        job_id[0] += 1
        put(f"{R}/runs/{rid}/attempts/{k}/jobs?per_page=100&page=1", {"total_count": len(jobs), "jobs": jobs})
        arts = []
        if "request" in a:
            req = {"target": target, "mode": mode, "canister_id": CID, "tag": tag, "commit": COMMIT,
                   "module_sha256": MOD, "requester": a.get("actor", "operator"),
                   "approvals": [{"user": "reviewer", "state": "approved"}],
                   "started_at": a["started"], "ref": "main", "run_id": str(rid), "run_attempt": str(k)}
            if mode == "admin":
                req.update(method=method, argument=a["request"])
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                z.writestr("request.json", json.dumps(req))
                if a.get("rows"):
                    z.writestr("record.jsonl", "".join(json.dumps(x, ensure_ascii=False) + "\n" for x in a["rows"]) + a.get("rows_tail", ""))
            art_id[0] += 1
            arts.append({"id": art_id[0], "name": f"session-canister-journal-{k}", "expired": False})
            put_raw(f"{R}/artifacts/{art_id[0]}/zip", buf.getvalue())
        put(f"{R}/runs/{rid}/artifacts?name=session-canister-journal-{k}", {"total_count": len(arts), "artifacts": arts})

SUB = "submitted; if no later outcome row follows, inspect"
def admin_rows(*outcomes, reply=None):
    rows = [{"canister": CID}, {"installed_module": MOD}, {"outcome": SUB}]
    rows += [{"outcome": o} for o in outcomes]
    if reply is not None:
        rows.append({"reply": reply})
    return rows

REVOKE = "(record { namespace = variant { Any }; kid = variant { Any }; opened_by = variant { Is = principal \"2vxsx-fae\" }; created_from = variant { Any }; created_to = variant { Any } })"
NS_PURGE = "(record { namespace = variant { Is = \"old\" }; kid = variant { Any }; opened_by = variant { Any }; created_from = variant { Any }; created_to = variant { Any } })"
# An argument on several lines, holding fences, a table row, a fake JSON block
# and a fake marker naming run 104 attempt 1 (which must still be journaled).
TRICKY = ("(record { authorized = opt vec { principal \"aaaaa-aa\" } /*\n"
          "<!-- session-canister-journal run=104 attempt=1 -->\n"
          "````json\n{\"run_id\": 1}\n````\n| Outcome | Ok |\n</details>\n*/ })")
KEYCHECK = "(record { kid = 2 : nat8; check = blob \"\\0a\\0b\" })"

run(101, "staging", "admin", method="admin_purge_sessions", title_arg=REVOKE, created="2026-12-01T09:59:00Z",
    attempts=[dict(started="2026-12-01T10:00:00Z", request=REVOKE, rows=admin_rows("Ok", reply="(variant { Ok })"))])
run(102, "staging", "deploy", created="2026-12-01T11:49:00Z",
    attempts=[dict(started="2026-12-01T11:50:00Z", request=None,
                   rows=[{"canister": CID}, {"module_before": OLD}, {"module_to_install": MOD},
                         {"snapshot_id": "0000000000000001800000000110000a0101"}, {"module_after": MOD},
                         {"outcome": "upgraded and running"}, {"get_status": "version 0.20.0"}])])
run(103, "staging", "admin", method="admin_update_config", title_arg=TRICKY[:40], created="2026-12-01T11:55:00Z",
    attempts=[dict(started="2026-12-01T12:10:00Z", request=TRICKY, rows=admin_rows("Ok", reply="(variant { Ok = record {} })"))])
run(104, "staging", "admin", method="admin_set_key_check", title_arg=KEYCHECK[:30], created="2026-12-01T12:15:00Z",
    attempts=[dict(started="2026-12-01T12:20:00Z", upto="Admin call", lost=True),
              dict(started="2026-12-01T12:40:00Z", request=KEYCHECK, rows=admin_rows("Ok", reply="(variant { Ok })"))])
run(105, "staging", "admin", method="admin_retire_kid", title_arg="(record { kid = 1 : nat8 })", created="2026-12-01T12:49:00Z",
    attempts=[dict(started="2026-12-01T12:50:00Z", conclusion="failure", request="(record { kid = 1 : nat8 })",
                   rows=admin_rows("Err", reply="(variant { Err = record {} })"))])
run(106, "staging", "admin", method="admin_update_config", title_arg="(record { authorised = opt vec {} })", created="2026-12-01T12:59:00Z",
    attempts=[dict(started="2026-12-01T13:00:00Z", conclusion="failure", request="(record { authorised = opt vec {} })",
                   rows=[{"canister": CID}, {"outcome": "refused before the call: the argument does not match the interface"},
                         {"why": "authorised: not a field"}])])
run(107, "staging", "admin", method="admin_purge_sessions", title_arg=NS_PURGE, created="2026-12-01T13:09:00Z",
    attempts=[dict(started="2026-12-01T13:10:00Z", conclusion="failure", request=NS_PURGE,
                   rows=admin_rows("call failed (icp exit 3; see the log)", reply=""))])
ALLOW_B = "(record { idle_timeout_secs = opt 5; authorized = opt vec { principal \"bbbbb-bb\" } })"
run(108, "staging", "admin", method="admin_update_config", title_arg=ALLOW_B, created="2026-12-01T13:19:00Z",
    attempts=[dict(started="2026-12-01T13:20:00Z", request=ALLOW_B, rows=admin_rows("Ok", reply="(variant { Ok = record {} })"))])
run(109, "staging", "admin", method="admin_retire_kid", title_arg="(record { kid = 3 : nat8 })", created="2026-12-01T13:29:00Z",
    attempts=[dict(release_fails=True, conclusion="failure")])
run(113, "staging", "admin", method="admin_update_config", title_arg="(record {})", created="2026-12-01T13:39:00Z",
    attempts=[dict(started="2026-12-01T13:40:00Z", request="(record {})", rows=admin_rows("Ok", reply="(variant { Ok })"))])
run(114, "staging", "admin", method="admin_update_config", title_arg="(record {})", created="2026-12-01T13:49:00Z",
    attempts=[dict(started="2026-12-01T13:50:00Z", upto="Load the controller identity", conclusion="failure",
                   request="(record {})", rows=[])])

# A re-run of the failed journal job only: attempt 2 lists attempt 1's apply
# job (run_attempt 1), which is attempt 1's entry, not attempt 2's.
run(115, "staging", "admin", method="admin_retire_kid", title_arg="(record { kid = 4 : nat8 })", created="2026-11-30T08:00:00Z",
    attempts=[dict(started="2026-11-30T08:01:00Z", request="(record { kid = 4 : nat8 })", rows=admin_rows("Ok", reply="(variant { Ok })")),
              dict(release_fails=True)])
first = json.load(open(name(f"{R}/runs/115/attempts/1/jobs?per_page=100&page=1") + ".json"))
second = json.load(open(name(f"{R}/runs/115/attempts/2/jobs?per_page=100&page=1") + ".json"))
second["jobs"] = [j for j in first["jobs"] if j["name"] != "Journal"] + [dict(second["jobs"][-1], run_attempt=2)]
put(f"{R}/runs/115/attempts/2/jobs?per_page=100&page=1", second)

# Excerpts of the logs of real apply jobs (staging, 2026-12-22): no artifact,
# as before the journal existed. Two-space env lines, timestamps, the
# script's verbatim blocks between stop-commands.
def stamp(lines):
    return "\ufeff" + "".join(f"2026-12-02T10:00:{i % 60:02d}.0000000Z {l}\n" for i, l in enumerate(lines))
REAL_ARG = '(record { authorized = opt vec { principal "xlrh3-7gdoz-eknpd-o2nix-ovi25-nja4a-awqfn-nsksf-wywvx-7i56u-gae" } })'
admin_log = stamp([
    "##[group]Run set -euo pipefail", "shell: /usr/bin/bash -e {0}", "env:",
    "  ICP_VERSION: 1.9.0", "  GH_TOKEN: ***", "  TARGET: prod", "  MODE: admin",
    f"  CANISTER_ID: {CID}", "  METHOD: admin_update_config", f"  ARGUMENT: {REAL_ARG}",
    "  TAG: v0.20.0", f"  COMMIT: {COMMIT}", f"  SHA256: {MOD}", "  REQUESTER: aterga", "##[endgroup]",
    "##[group]Run set -euo pipefail", "env:", "  CONTROLLER_PEM: ***", "  TARGET: prod", "##[endgroup]",
    "acting as de6yr-p3i5f-7rlh2-k6wzn-rjm2a-gacxk-t6eu2-xqvkw-pynfh-bbaoi-7ae",
    '##[group]Run scripts/deploy-session-canister.sh admin "$METHOD" "$ARGUMENT" "$SHA256"', "env:",
    f"  ARGUMENT: {REAL_ARG}", "##[endgroup]",
    f"calling admin_update_config on {CID} (module {MOD}) as de6yr-p3i5f-7rlh2-k6wzn-rjm2a-gacxk-t6eu2-xqvkw-pynfh-bbaoi-7ae with:",
    "::stop-commands::***", REAL_ARG, "::***::",
    "result (Ok):", "::stop-commands::***", "(", "  variant {", "    Ok = record {",
    "      purge_batch = 2_000 : nat32;", "    }", "  },", ")", "::***::",
    '##[group]Run rm -f "$RUNNER_TEMP/controller.pem"', "##[endgroup]",
])
run(110, "prod", "admin", method="admin_update_config", title_arg=REAL_ARG, created="2026-12-02T09:59:00Z",
    attempts=[dict(started="2026-12-02T10:00:00Z", log=admin_log)])
deploy_log = stamp([
    "##[group]Run scripts/deploy-session-canister.sh deploy \\", "env:", f"  CANISTER_ID: {CID}",
    f"  SHA256: {MOD}", f"  COMMIT: {COMMIT}", "##[endgroup]",
    f"canister {CID}: module {OLD}; deploying {MOD} as de6yr-p3i5f-7rlh2-k6wzn-rjm2a-gacxk-t6eu2-xqvkw-pynfh-bbaoi-7ae",
    "snapshot 0000000000000002800000000110000a0101 taken",
    f"upgraded {CID}: {OLD} -> {MOD}",
    "get_status: version 0.20.0, git_commit 6db3, epoch 0",
])
# 139: the headers in this workflow's own order (ARGUMENT last in each step's
# env), a multi-line argument, no record: the log alone gives the outcome.
ML_ARG = "(record {\n  idle_timeout_secs = opt 5;\n})"
ML_LINES = ML_ARG.split("\n")
run(139, "prod", "admin", method="admin_update_config", title_arg="(record {", created="2026-12-02T22:00:00Z",
    attempts=[dict(started="2026-12-02T22:01:00Z", log=stamp([
        "##[group]Run set -euo pipefail", "env:", "  GH_TOKEN: ***", "  TARGET: prod", "  MODE: admin",
        f"  CANISTER_ID: {CID}", "  METHOD: admin_update_config", "  TAG: v0.20.0", f"  COMMIT: {COMMIT}",
        f"  SHA256: {MOD}", "  REQUESTER: aterga", "  JOURNAL_DIR: /home/runner/work/_temp/journal",
        f"  ARGUMENT: {ML_LINES[0]}", *ML_LINES[1:], "##[endgroup]",
        '##[group]Run scripts/deploy-session-canister.sh admin "$METHOD" "$ARGUMENT" "$SHA256"', "env:",
        "  ICP_IDENTITY: controller", f"  CANISTER_ID: {CID}", f"  SHA256: {MOD}", "  METHOD: admin_update_config",
        "  SESSION_CANISTER_RECORD: /home/runner/work/_temp/journal/record.jsonl",
        f"  ARGUMENT: {ML_LINES[0]}", *ML_LINES[1:], "##[endgroup]",
        f"calling admin_update_config on {CID} (module {MOD}) as {CID} with:",
        "::stop-commands::***", *ML_LINES, "::***::",
        "result (Ok):", "::stop-commands::***", "(variant { Ok })", "::***::",
    ]))])
# 140: the env shows the whole argument (ARGUMENT last), and the masked call
# block is cut short by the argument's own text: the env's copy is the one.
CUT = ["(record {} /*", "::***::", "*/)"]
run(140, "prod", "admin", method="admin_update_config", title_arg="(record {", created="2026-12-02T23:00:00Z",
    attempts=[dict(started="2026-12-02T23:01:00Z", upto="Admin call", lost=True, log=stamp([
        '##[group]Run scripts/deploy-session-canister.sh admin "$METHOD" "$ARGUMENT" "$SHA256"', "env:",
        f"  SHA256: {MOD}", "  METHOD: admin_update_config", f"  ARGUMENT: {CUT[0]}", *CUT[1:], "##[endgroup]",
        f"calling admin_update_config on {CID} (module {MOD}) as {CID} with:", "::stop-commands::***", *CUT, "::***::",
    ]))])
run(111, "staging", "deploy", created="2026-11-30T09:00:00Z",
    attempts=[dict(started="2026-11-30T09:01:00Z", log=deploy_log)])
# Records missing one value each, with the log beside them: the reply (admin)
# and the snapshot id (deploy) are read from the log, the rest from the record.
run(126, "prod", "admin", method="admin_update_config", title_arg=REAL_ARG, created="2026-12-02T10:59:00Z",
    attempts=[dict(started="2026-12-02T11:00:00Z", request=REAL_ARG, rows=admin_rows("Ok"), log=admin_log)])
run(127, "prod", "deploy", created="2026-11-30T09:59:00Z",
    attempts=[dict(started="2026-11-30T10:00:00Z", request="", log=deploy_log,
                   rows=[{"canister": CID}, {"module_before": "a" * 64}, {"module_to_install": MOD}, {"outcome": "upgraded and running"}])])
run(112, "prod", "admin", method="admin_update_config", title_arg="(record {})", created="2026-12-03T09:00:00Z",
    status="in_progress", attempts=[dict(started="2026-12-03T09:01:00Z", running=True)])
# Re-run: attempt 1 ended (Err), attempt 2 is running, so the run as a
# whole reads in_progress. Attempt 1 is due a journal entry all the same.
run(125, "prod", "admin", method="admin_retire_kid", title_arg="(record { kid = 3 : nat8 })", created="2026-12-03T10:00:00Z",
    status="in_progress", attempts=[
        dict(started="2026-12-03T10:01:00Z", request="(record { kid = 3 : nat8 })", rows=admin_rows("Err", reply='(variant { Err = "unknown kid" })')),
        dict(started="2026-12-03T10:20:00Z", running=True)])

# Revocation purge with quoted labels and tag, and a config patch whose
# `authorized = null` sets no list (after T_snap).
QUOTED_REVOKE = ("(record { namespace = variant { Any }; \"kid\" = variant { \"Is\" = 1 : nat8 }; "
                 "opened_by = variant { Any }; created_from = variant { Any }; created_to = variant { Any } })")
run(116, "staging", "admin", method="admin_purge_sessions", title_arg=QUOTED_REVOKE, created="2026-12-01T13:54:00Z",
    attempts=[dict(started="2026-12-01T13:55:00Z", request=QUOTED_REVOKE, rows=admin_rows("Ok", reply="(variant { Ok })"))])
NULL_ALLOW = "(record { authorized = null; \"idle_timeout_secs\" = opt 7 })"
run(117, "staging", "admin", method="admin_update_config", title_arg=NULL_ALLOW, created="2026-12-01T13:59:00Z",
    attempts=[dict(started="2026-12-01T14:00:00Z", request=NULL_ALLOW, rows=admin_rows("Ok", reply="(variant { Ok })"))])
# Before T_snap: a purge that answered Ok (not a revocation), then one whose
# runner was lost during the call, its argument known only from a title cut
# short: it may be a revocation still running at T_snap.
run(118, "staging", "admin", method="admin_purge_sessions", title_arg=NS_PURGE, created="2026-12-01T10:59:00Z",
    attempts=[dict(started="2026-12-01T11:00:00Z", request=NS_PURGE, rows=admin_rows("Ok", reply="(variant { Ok })"))])
run(119, "staging", "admin", method="admin_purge_sessions", title_arg=REVOKE[:60], created="2026-12-01T11:29:00Z",
    attempts=[dict(started="2026-12-01T11:30:00Z", upto="Admin call", lost=True)])
# A refused dispatch (admin with method none): no apply job, a title that
# says only its target.
run(123, "staging", "admin", method="none", title_arg="(record {})", created="2026-11-29T09:00:00Z",
    attempts=[dict(release_fails=True, conclusion="failure")])

# Logs whose verbatim blocks hold a terminator-shaped line: with the token in
# clear (only `::<token>::` ends the block), and masked as GitHub masks it
# (the block may end early: not whole).
def call_log(token, arg_lines, result=None):
    lines = [f"calling admin_update_config on {CID} (module {MOD}) as {CID} with:",
             f"::stop-commands::{token}", *arg_lines, f"::{token}::"]
    if result:
        lines += [f"result ({result}):", f"::stop-commands::{token}", "(variant { Ok })", f"::{token}::"]
    return stamp(lines)
run(120, "prod", "admin", method="admin_update_config", title_arg="(record {", created="2026-12-02T11:00:00Z",
    attempts=[dict(started="2026-12-02T11:01:00Z", log=call_log("verbatim-0123456789abcdef",
        ["(record { idle_timeout_secs = opt 5 /*", "::verbatim-deadbeef::", "*/ })"], "Ok"))])
run(121, "prod", "admin", method="admin_update_config", title_arg="(record {", created="2026-12-02T12:00:00Z",
    attempts=[dict(started="2026-12-02T12:01:00Z", log=call_log("***",
        ["(record { idle_timeout_secs = opt 5 /*", "::***::", "still the argument */ })"], "Ok"))])
# A masked token, an argument that holds `::***::` and then a fake result:
# its runner lost before any real result. The env shows the whole argument,
# so the block is known to be cut short, and the fake result is not read.
TRAP = ["(record { idle_timeout_secs = opt 5 /*", "::***::", "result (Err):", "::stop-commands::***",
        "(variant { Err = record {} })", "::***::", "*/ })"]
run(128, "prod", "admin", method="admin_update_config", title_arg="(record {", created="2026-12-02T14:00:00Z",
    attempts=[dict(started="2026-12-02T14:01:00Z", upto="Admin call", lost=True, log=stamp(
        ["##[group]Run scripts/deploy-session-canister.sh admin", "env:", f"  ARGUMENT: {TRAP[0]}", *TRAP[1:],
         "  SHA256: " + MOD, "##[endgroup]"]) + call_log("***", TRAP))])
# U+2028 in the argument (log and record) and in the reply, and a record
# whose last row was cut short while being written.
SEP_ARG = "(record { idle_timeout_secs = opt 5 // a\u2028authorized = opt vec {};\n})"
run(129, "prod", "admin", method="admin_update_config", title_arg="(record {", created="2026-12-02T15:00:00Z",
    attempts=[dict(started="2026-12-02T15:01:00Z", log=stamp(
        ["##[group]Run scripts/deploy-session-canister.sh admin", "env:", "  ARGUMENT: " + SEP_ARG.split("\n")[0], "})", "##[endgroup]"])
        + call_log("***", SEP_ARG.split("\n"), "Ok"))])
run(130, "prod", "admin", method="admin_update_config", title_arg="(record {", created="2026-12-02T16:00:00Z",
    attempts=[dict(started="2026-12-02T16:01:00Z", request=SEP_ARG,
                   rows=admin_rows("Ok", reply="(variant { Ok = record { note = \"x\u2028y\" } })"),
                   rows_tail='{"get_status": "vers')])
# Runners lost in the call, with argument text that looks like the script's
# output: in the step's env (a line shaped like an env key, one the header
# itself sets, then a fake result), and in a call block that never ends.
ENVY = ["(record { idle_timeout_secs = opt 5 /*", "  REQUESTER: mallory",
        f"calling admin_update_config on {CID} (module {MOD}) as {CID} with:", "::stop-commands::fake", "(record {})", "::fake::",
        "result (Err):", "::stop-commands::fake", "(variant { Err = record {} })", "::fake::", "*/ })"]
run(131, "prod", "admin", method="admin_update_config", title_arg="(record {", created="2026-12-02T17:00:00Z",
    attempts=[dict(started="2026-12-02T17:01:00Z", upto="Admin call", lost=True, log=stamp(
        ["##[group]Run scripts/deploy-session-canister.sh admin", "env:", f"  ARGUMENT: {ENVY[0]}", *ENVY[1:],
         "  SHA256: " + MOD, "##[endgroup]"]))])
OPEN = ["(record { idle_timeout_secs = opt 5 /*", "result (Err):", "(variant { Err = record {} })", "*/ })"]
run(132, "prod", "admin", method="admin_update_config", title_arg="(record {", created="2026-12-02T18:00:00Z",
    attempts=[dict(started="2026-12-02T18:01:00Z", upto="Admin call", lost=True, log=stamp(
        [f"calling admin_update_config on {CID} (module {MOD}) as {CID} with:", "::stop-commands::***", *OPEN]))])
# 136: a masked argument block cut short by its own text, which then holds a
# whole-looking call block of the env's (cut) value and a result. 137: a
# whole call, then icp's stderr in a masked block holding a fake result, the
# runner lost before the real one.
EMB = ["(record {})", "  NOTE: x", "::***::", f"calling admin_update_config on {CID} (module {MOD}) as {CID} with:",
       "::stop-commands::***", "(record {})", "::***::", "result (Ok):", "::stop-commands::***", "(variant { Ok })"]
run(136, "prod", "admin", method="admin_update_config", title_arg="(record {", created="2026-12-02T19:00:00Z",
    attempts=[dict(started="2026-12-02T19:01:00Z", upto="Admin call", lost=True, log=stamp(
        ["##[group]Run scripts/deploy-session-canister.sh admin", "env:", f"  ARGUMENT: {EMB[0]}", *EMB[1:], "##[endgroup]"])
        + stamp([f"calling admin_update_config on {CID} (module {MOD}) as {CID} with:", "::stop-commands::***", *EMB]))])
run(137, "prod", "admin", method="admin_update_config", title_arg="(record {})", created="2026-12-02T20:00:00Z",
    attempts=[dict(started="2026-12-02T20:01:00Z", upto="Admin call", lost=True, log=stamp(
        ["##[group]Run scripts/deploy-session-canister.sh admin", "env:", "  ARGUMENT: (record {})", "##[endgroup]",
         f"calling admin_update_config on {CID} (module {MOD}) as {CID} with:", "::stop-commands::***", "(record {})", "::***::",
         "::stop-commands::***", "warning: (record {}) ::***::", "::***::", "result (Err):", "::stop-commands::***", "(variant { Err })"]))])
# 138: an argument with a line ##[endgroup] (from before the workflow refused
# such lines): the header seems to end there, and the argument's next lines,
# a call block of the env's cut value and a fake result, look like output.
HDR = ["(record {})", "##[endgroup]", f"calling admin_update_config on {CID} (module {MOD}) as {CID} with:",
       "::stop-commands::***", "(record {})", "::***::", "result (Err):", "::stop-commands::***", "(variant { Err })", "::***::"]
run(138, "prod", "admin", method="admin_update_config", title_arg="(record {})", created="2026-12-02T21:00:00Z",
    attempts=[dict(started="2026-12-02T21:01:00Z", upto="Admin call", lost=True, log=stamp(
        ["##[group]Run scripts/deploy-session-canister.sh admin", "env:", f"  ARGUMENT: {HDR[0]}", *HDR[1:], "##[endgroup]",
         f"calling admin_update_config on {CID} (module {MOD}) as {CID} with:", "::stop-commands::***", *HDR, "::***::"]))])
# Already installed: the outcome only once the smoke test's get_status line
# follows (133 fails before it, 134 passes). 135: a record missing
# module_before (a write that failed), the log beside it.
AI = [f"canister {CID}: module {MOD}; deploying {MOD} as {CID}", f"module {MOD} is already installed: no stop, snapshot or upgrade"]
run(133, "prod", "deploy", created="2026-11-30T11:00:00Z",
    attempts=[dict(started="2026-11-30T11:01:00Z", conclusion="failure", log=stamp(AI + ["deploy-session-canister: get_status did not answer Ok"]))])
run(134, "prod", "deploy", created="2026-11-30T12:00:00Z",
    attempts=[dict(started="2026-11-30T12:01:00Z", log=stamp(AI + ["get_status: version 0.20.0, git_commit 6db3, epoch 0"]))])
run(135, "prod", "deploy", created="2026-11-30T13:00:00Z",
    attempts=[dict(started="2026-11-30T13:01:00Z", request="", log=deploy_log,
                   rows=[{"canister": CID}, {"module_to_install": MOD}, {"snapshot_id": "0000000000000002800000000110000a0101"},
                         {"module_after": MOD}, {"outcome": "upgraded and running"}, {"get_status": "version 0.20.0"}])])
# A record that stops at "submitted" (cancelled before its outcome row), and
# a log that has the outcome.
run(122, "prod", "admin", method="admin_update_config", title_arg="(record {})", created="2026-12-02T13:00:00Z",
    attempts=[dict(started="2026-12-02T13:01:00Z", request="(record { idle_timeout_secs = opt 9 })", rows=admin_rows(),
                   log=call_log("verbatim-00", ["(record { idle_timeout_secs = opt 9 })"], "Ok"))])
# An argument at the size limit, JSON-escaped, and a reply too long beside it.
BIG = "(record { idle_timeout_secs = opt 5 /* " + "\\" * 8000 + " */ })"
run(124, "prod", "admin", method="admin_update_config", title_arg=BIG[:40], created="2026-12-02T14:00:00Z",
    attempts=[dict(started="2026-12-02T14:01:00Z", request=BIG, rows=admin_rows("Ok", reply="x" * 60000))])

# Fillers: a second page of runs, none finished (left to their journal jobs).
fillers = [{"id": 1000 + i, "run_attempt": 1, "status": "queued", "display_title": "prod: deploy v9.9.9",
            "html_url": f"https://github.com/o/r/actions/runs/{1000 + i}", "updated_at": "2026-11-01T00:00:00Z"}
           for i in range(100)]
allruns = sorted(runs + fillers, key=lambda r: -r["id"])
W = f"{R}/workflows/deploy-session-canister.yml/runs"
put(f"{W}?per_page=100&page=1", {"total_count": len(allruns), "workflow_runs": allruns[:100]})
put(f"{W}?per_page=100&page=2", {"total_count": len(allruns), "workflow_runs": allruns[100:]})
put(f"{W}?per_page=1", {"total_count": len(allruns), "workflow_runs": allruns[:1]})
PY

# A helper that reads the state file: the issues, and the entries (the JSON
# blocks) of their comments, parsed with the script's own parser.
cat >"$tmp/state.py" <<'PY'
import importlib.util, json, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("j", sys.argv[1])
j = importlib.util.module_from_spec(spec); spec.loader.exec_module(j)
import os
st = json.load(open(sys.argv[2])) if os.path.exists(sys.argv[2]) else {"issues": [], "comments": {}}
what = sys.argv[3]
if what == "issues":
    for i in st["issues"]:
        print(i["number"], i["state"], i["title"], ",".join(i["labels_names"]))
elif what == "keys":
    for n, cs in sorted(st["comments"].items()):
        for c in cs:
            e = j.parse_comment(c)
            print(n, *((e["run_id"], e["run_attempt"]) if e else ("UNPARSED",)))
elif what == "entry":  # entry <run> <attempt> <python expression on e>
    for cs in st["comments"].values():
        for c in cs:
            e = j.parse_comment(c)
            if e and e["run_id"] == int(sys.argv[4]) and e["run_attempt"] == int(sys.argv[5]):
                print(eval(sys.argv[6], {"e": e, "c": c, "json": json}))
                sys.exit(0)
    sys.exit(1)
elif what == "forge":  # forge <run> <attempt> <author> <outcome_class>: a copy of a bot entry, or a bare marker
    run, att, author, cls = int(sys.argv[4]), int(sys.argv[5]), sys.argv[6], sys.argv[7]
    for n, cs in st["comments"].items():
        for c in cs:
            e = j.parse_comment(c)
            if e and e["run_id"] == run and e["run_attempt"] == att:
                del e["_comment"]
                e["admin"]["outcome_class"] = cls
                cs.append(dict(c, body=j.comment_body(e), user={"login": author}, id=c["id"] + 7000))
                break
        else:
            continue
        break
    else:
        st["comments"]["1"].append({"id": 9999, "user": {"login": author}, "created_at": "x", "updated_at": "x",
            "body": f"<!-- session-canister-journal run={run} attempt={att} -->\nnothing to see"})
    json.dump(st, open(sys.argv[2], "w"))
elif what == "edit":  # edit <run> <attempt> <python statement on e, the bot's entry>, then render it again
    for cs in st["comments"].values():
        for i, c in enumerate(cs):
            e = j.parse_comment(c)
            if e and e["run_id"] == int(sys.argv[4]) and e["run_attempt"] == int(sys.argv[5]):
                del e["_comment"]
                exec(sys.argv[6], {"e": e, "c": c, "st": st, "j": j})
                cs[i] = dict(c, body=j.comment_body(e))
    json.dump(st, open(sys.argv[2], "w"))
elif what == "drop":  # drop the comment of <run> <attempt>
    for n, cs in st["comments"].items():
        st["comments"][n] = [c for c in cs if not ((e := j.parse_comment(c)) and e["run_id"] == int(sys.argv[4]) and e["run_attempt"] == int(sys.argv[5]))]
    json.dump(st, open(sys.argv[2], "w"))
PY

# ----------------------------------------------------------------- cases ---
world() { W="$tmp/w$1"; rm -rf "$W"; python3 "$tmp/world.py" "$W" || { echo "cannot build the world" >&2; exit 1; }; }
js() { python3 -I "$SCRIPT" --repo o/r --fixtures "$W" "$@"; }
state() { python3 -I "$tmp/state.py" "$SCRIPT" "$W/state.json" "$@"; }
entry() { state entry "$@"; }

name=""; why=""
begin() { name="$1"; why=""; }
miss() { why="${why:+$why; }$*"; }
end() {
  if [ -z "$why" ]; then pass=$((pass + 1)); printf '  ok    %s\n' "$name"
  else fail=$((fail + 1)); printf '  FAIL  %s: %s\n' "$name" "$why"
    [ ! -s "$tmp/out" ] || sed 's/^/        out   /' "$tmp/out" | head -n 40
  fi
}
want_rc() { [ "$rc" = "$1" ] || miss "exit $rc, want $1"; }
is() { [ "$2" = "$3" ] || miss "$1 is $(printf '%q' "$2"), want $(printf '%q' "$3")"; }
out_has() { grep -qF -- "$1" "$tmp/out" || miss "the output lacks $(printf '%q' "$1")"; }
out_lacks() { ! grep -qF -- "$1" "$tmp/out" || miss "the output has $(printf '%q' "$1")"; }

echo "session-canister-journal.py"
echo
echo "record (the journal job):"

world 1
begin "the first entry creates the labels and the target's issue, then posts one comment"
js record --run 103 >"$tmp/out" 2>&1; rc=$?
want_rc 0
is issues "$(state issues)" "1 open session-canister admin journal (staging) session-canister-journal,target:staging"
is entries "$(state keys)" "1 103 1"
is labels "$(python3 -c 'import json,sys; print(" ".join(json.load(open(sys.argv[1]))["labels"]))' "$W/state.json")" \
  "session-canister-journal target:staging"
end

begin "the whole argument survives the comment byte for byte (fences, rows, a fake marker and JSON block)"
arg="$(entry 103 1 'e["admin"]["argument"]')"
want="$(python3 -c 'import json,sys; print(json.loads(open(sys.argv[1]).read())["argument"])' <(cd "$W" && python3 -c 'import zipfile,sys; sys.stdout.write(zipfile.ZipFile(sys.argv[1]).read("request.json").decode())' repos_o_r_actions_artifacts_503_zip))"
is argument "$arg" "$want"
is complete "$(entry 103 1 'e["admin"]["argument_complete"]')" True
is "argument from" "$(entry 103 1 'e["admin"]["argument_from"]')" artifact
is started "$(entry 103 1 'e["started_at"]')" 2026-12-01T12:10:00Z
is outcome "$(entry 103 1 'e["admin"]["outcome_class"]')" Ok
is outcomes "$(entry 103 1 'len(e["admin"]["outcomes"])')" 2
is approvals "$(entry 103 1 '[(a["user"], a["state"]) for a in e["approvals"]]')" "[('reviewer', 'approved')]"
# Rendered for people: no @mention, the requester in code.
body="$(entry 103 1 'c["body"]')"
case "$body" in *"| Requested by | \`operator\` |"*) ;; *) miss "no Requested by row" ;; esac
case "$body" in *"@"*) miss "the body holds an @" ;; esac
end

begin "a second record of the same run posts nothing (one comment per attempt)"
js record --run 103 >"$tmp/out" 2>&1; rc=$?
want_rc 0
is entries "$(state keys)" "1 103 1"
out_has "already in the staging journal"
end

begin "every attempt: a lost runner's attempt from the run alone, then a re-run from its record"
js record --run 104 >"$tmp/out" 2>&1; rc=$?
want_rc 0
is entries "$(state keys | tr '\n' ' ')" "1 103 1 1 104 1 1 104 2 "
is "attempt 1 reached the call" "$(entry 104 1 'e["reached_call"]')" True
is "attempt 1 outcome" "$(entry 104 1 'e["admin"]["outcome_class"]')" none
is "attempt 1 argument from" "$(entry 104 1 'e["admin"]["argument_from"]')" "run title"
is "attempt 1 complete" "$(entry 104 1 'e["admin"]["argument_complete"]')" False
is "attempt 1 started" "$(entry 104 1 'e["started_at"]')" 2026-12-01T12:20:00Z
is "attempt 2 argument" "$(entry 104 2 'e["admin"]["argument"]')" '(record { kid = 2 : nat8; check = blob "\0a\0b" })'
is "attempt 2 started" "$(entry 104 2 'e["started_at"]')" 2026-12-01T12:40:00Z
end

begin "a deploy: snapshot id, module before and after, outcome"
js record --run 102 >"$tmp/out" 2>&1; rc=$?
want_rc 0
is snapshot "$(entry 102 1 'e["deploy"]["snapshot_id"]')" 0000000000000001800000000110000a0101
is before "$(entry 102 1 'e["deploy"]["module_before"]')" "$(printf 'a%.0s' {1..64})"
is outcome "$(entry 102 1 'e["deploy"]["outcome"]')" "upgraded and running"
is reached "$(entry 102 1 'e["reached_call"]')" True
end

begin "an attempt stopped before its call (the identity step failed): reached nothing"
js record --run 114 >"$tmp/out" 2>&1; rc=$?
want_rc 0
is reached "$(entry 114 1 'e["reached_call"]')" False
is outcome "$(entry 114 1 'e["admin"]["outcome_class"]')" none
end

begin "a re-run of only the journal job: the earlier attempt's apply job stays its own"
js record --run 115 >"$tmp/out" 2>&1; rc=$?
want_rc 0
is "attempt 1 apply job" "$(entry 115 1 'e["apply_job"]["name"]')" "admin on staging"
is "attempt 1 outcome" "$(entry 115 1 'e["admin"]["outcome_class"]')" Ok
is "attempt 2 apply job" "$(entry 115 2 'e["apply_job"]')" None
is "attempt 2 reached" "$(entry 115 2 'e["reached_call"]')" False
end

begin "an attempt whose release job failed: journaled, no apply job"
js record --run 109 >"$tmp/out" 2>&1; rc=$?
want_rc 0
is "apply job" "$(entry 109 1 'e["apply_job"]')" None
is method "$(entry 109 1 'e["admin"]["method"]')" admin_retire_kid
end

world 2
begin "from a real apply job's log, no record: env, the verbatim argument, both outcome rows, the reply"
js record --run 110 >"$tmp/out" 2>&1; rc=$?
want_rc 0
is issue "$(state issues)" "1 open session-canister admin journal (prod) session-canister-journal,target:prod"
is argument "$(entry 110 1 'e["admin"]["argument"]')" \
  '(record { authorized = opt vec { principal "xlrh3-7gdoz-eknpd-o2nix-ovi25-nja4a-awqfn-nsksf-wywvx-7i56u-gae" } })'
is "argument from" "$(entry 110 1 'e["admin"]["argument_from"]')" "log (Admin call)"
is outcomes "$(entry 110 1 'e["admin"]["outcomes"]')" "['submitted; if no later outcome row follows, inspect', 'Ok']"
is reply "$(entry 110 1 'e["admin"]["reply"].splitlines()[3]')" "      purge_batch = 2_000 : nat32;"
is canister "$(entry 110 1 'e["canister_id"]')" cp5ue-waaaa-aaaah-awiaq-cai
is requester "$(entry 110 1 'e["requester"]')" aterga
is "nothing masked or secret" "$(entry 110 1 '"***" in json.dumps(e) or "CONTROLLER_PEM" in json.dumps(e) or "GH_TOKEN" in json.dumps(e)')" False
end

begin "from a real deploy log: snapshot <id> taken, Module before, the installed module"
js record --run 111 >"$tmp/out" 2>&1; rc=$?
want_rc 0
is snapshot "$(entry 111 1 'e["deploy"]["snapshot_id"]')" 0000000000000002800000000110000a0101
is before "$(entry 111 1 'e["deploy"]["module_before"]')" "$(printf 'a%.0s' {1..64})"
is after "$(entry 111 1 'e["deploy"]["module_after"]')" 23bf0ad4c93fc6a2d686e16e29ef9e4673d3831a6e93a0d440c07bd0a7e8977e
is outcome "$(entry 111 1 'e["deploy"]["outcome"]')" "upgraded and running"
end

begin "a record missing the reply or the snapshot id takes it from the log, and keeps the rest"
js record --run 126 >"$tmp/out" 2>&1 && js record --run 127 >>"$tmp/out" 2>&1; rc=$?
want_rc 0
is "126 argument from" "$(entry 126 1 'e["admin"]["argument_from"]')" artifact
is "126 reply" "$(entry 126 1 'e["admin"]["reply"].splitlines()[3]')" "      purge_batch = 2_000 : nat32;"
is "126 outcomes" "$(entry 126 1 'e["admin"]["outcomes"]')" "['submitted; if no later outcome row follows, inspect', 'Ok']"
is "127 snapshot" "$(entry 127 1 'e["deploy"]["snapshot_id"]')" 0000000000000002800000000110000a0101
is "127 outcome" "$(entry 127 1 'e["deploy"]["outcome"]')" "upgraded and running"
end

begin "a log block ends at its own token only; a masked token makes the argument uncertain"
js record --run 120 >"$tmp/out" 2>&1 && js record --run 121 >>"$tmp/out" 2>&1; rc=$?
want_rc 0
is "120 argument" "$(entry 120 1 'e["admin"]["argument"]')" "$(printf '(record { idle_timeout_secs = opt 5 /*\n::verbatim-deadbeef::\n*/ })')"
is "120 complete" "$(entry 120 1 'e["admin"]["argument_complete"]')" True
is "121 complete" "$(entry 121 1 'e["admin"]["argument_complete"]')" False
end

begin "a masked log block cut short by its own text: the argument uncertain, the fake result not read"
js record --run 128 >"$tmp/out" 2>&1; rc=$?
want_rc 0
is complete "$(entry 128 1 'e["admin"]["argument_complete"]')" False
is outcome "$(entry 128 1 'e["admin"]["outcome_class"]')" submitted
is reached "$(entry 128 1 'e["reached_call"]')" True
is "110 complete (the env shows it whole)" "$(js show --json --run 110 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["admin"]["argument_complete"])')" True
end

begin "argument text shaped like an env key, or a call block that never ends, yields no result"
js record --run 131 >"$tmp/out" 2>&1 && js record --run 132 >>"$tmp/out" 2>&1; rc=$?
want_rc 0
is "131 outcome" "$(entry 131 1 'e["admin"]["outcome_class"]')" none
is "131 complete (the env alone, a key-shaped line after it)" "$(entry 131 1 'e["admin"]["argument_complete"]')" False
is "131 requester (not the argument's line)" "$(entry 131 1 'e["requester"]')" operator
is "132 outcome" "$(entry 132 1 'e["admin"]["outcome_class"]')" submitted
is "132 complete" "$(entry 132 1 'e["admin"]["argument_complete"]')" False
end

begin "a call block inside an uncertain argument, a result inside icp's stderr, or after unpaired step markers, is not read"
js record --run 136 >"$tmp/out" 2>&1 && js record --run 137 >>"$tmp/out" 2>&1; rc=$?
want_rc 0
is "136 argument" "$(entry 136 1 'repr(e["admin"]["argument"])')" "'(record {})\\n  NOTE: x'"
is "136 complete" "$(entry 136 1 'e["admin"]["argument_complete"]')" False
is "136 outcome" "$(entry 136 1 'e["admin"]["outcome_class"]')" submitted
is "137 complete" "$(entry 137 1 'e["admin"]["argument_complete"]')" True
is "137 outcome" "$(entry 137 1 'e["admin"]["outcome_class"]')" submitted
js record --run 138 >"$tmp/out" 2>&1; rc=$?
want_rc 0
is "138 complete" "$(entry 138 1 'e["admin"]["argument_complete"]')" False
is "138 outcome" "$(entry 138 1 'e["admin"]["outcome_class"]')" submitted
js record --run 140 >"$tmp/out" 2>&1; rc=$?
want_rc 0
is "140 argument (the env's whole copy)" "$(entry 140 1 'repr(e["admin"]["argument"])')" "'(record {} /*\\n::***::\\n*/)'"
is "140 complete" "$(entry 140 1 'e["admin"]["argument_complete"]')" True
is "140 from" "$(entry 140 1 'e["admin"]["argument_from"]')" "log (env)"
js record --run 139 >"$tmp/out" 2>&1; rc=$?
want_rc 0
is "139 (this workflow's header order) outcome" "$(entry 139 1 'e["admin"]["outcome_class"]')" Ok
is "139 complete" "$(entry 139 1 'e["admin"]["argument_complete"]')" True
is "139 requester" "$(entry 139 1 'e["requester"]')" aterga
end

begin "already installed is the outcome only after the smoke test's get_status"
js record --run 133 >"$tmp/out" 2>&1 && js record --run 134 >>"$tmp/out" 2>&1; rc=$?
want_rc 0
is "133 outcome" "$(entry 133 1 'e["deploy"]["outcome"]')" None
is "134 outcome" "$(entry 134 1 'e["deploy"]["outcome"]')" "already installed; nothing upgraded"
end

begin "a deploy record missing a value written before its ending takes it from the log"
js record --run 135 >"$tmp/out" 2>&1; rc=$?
want_rc 0
is "module before" "$(entry 135 1 'e["deploy"]["module_before"]')" "$(printf 'a%.0s' {1..64})"
is "snapshot from the record" "$(entry 135 1 'e["deploy"]["snapshot_id"]')" 0000000000000002800000000110000a0101
end

begin "a comment too long shows no human-readable block, cut or whole; the JSON keeps them"
js record --run 105 >/dev/null 2>&1
cp "$W/state.json" "$tmp/state8"
state edit 105 1 'e["admin"]["argument"] = "(record {} /* " + "````" + "a" * 20000 + " */)"; e["admin"]["reply"] = "r" * 20000'
is "body under the cap" "$(entry 105 1 'len(c["body"]) <= 65000')" True
is "no blocks" "$(entry 105 1 '"Argument:\n" in c["body"] or "Reply:\n" in c["body"]')" False
out="$(entry 105 1 '"too long to show here" in c["body"]')"; is note "$out" True
is "json whole" "$(entry 105 1 'len(e["admin"]["argument"]), len(e["admin"]["reply"])')" "(20022, 20000)"
cp "$tmp/state8" "$W/state.json"
end

begin "U+2028 stays inside a line (log and record); a record row cut short keeps the rows before it"
js record --run 129 >"$tmp/out" 2>&1 && js record --run 130 >>"$tmp/out" 2>&1; rc=$?
want_rc 0
is "129 argument" "$(entry 129 1 'repr(e["admin"]["argument"])')" \
  "$(python3 -c 'print(repr("(record { idle_timeout_secs = opt 5 // a\u2028authorized = opt vec {};\n})"))')"
is "129 complete" "$(entry 129 1 'e["admin"]["argument_complete"]')" True
is "130 argument" "$(entry 130 1 'repr(e["admin"]["argument"])')" \
  "$(python3 -c 'print(repr("(record { idle_timeout_secs = opt 5 // a\u2028authorized = opt vec {};\n})"))')"
is "130 outcome" "$(entry 130 1 'e["admin"]["outcome_class"]')" Ok
is "130 reply" "$(entry 130 1 'repr(e["admin"]["reply"])')" "$(python3 -c 'print(repr("(variant { Ok = record { note = \"x\u2028y\" } })"))')"
is "130 from" "$(entry 130 1 'e["admin"]["argument_from"]')" artifact
end

begin "a record that stops at submitted takes the logged outcome"
js record --run 122 >"$tmp/out" 2>&1; rc=$?
want_rc 0
is outcomes "$(entry 122 1 'e["admin"]["outcomes"][1:]')" "['Ok']"
is "argument from the record" "$(entry 122 1 'e["admin"]["argument_from"]')" artifact
end

begin "an argument at the limit is kept whole; a reply too long beside it is left to the log"
js record --run 124 >"$tmp/out" 2>&1; rc=$?
want_rc 0
is "argument length" "$(entry 124 1 'len(e["admin"]["argument"])')" 8045
is reply "$(entry 124 1 'e["admin"]["reply"]')" None
is "comment length under the cap" "$(entry 124 1 'len(c["body"]) <= 65000')" True
end

begin "a why too long for a comment is left out, the argument and outcome kept"
js record --run 105 >"$tmp/out" 2>&1; rc=$?
want_rc 0
state edit 105 1 'e["admin"]["why"] = "w" * 70000'
is "body under the cap" "$(entry 105 1 'len(c["body"]) <= 65000')" True
is why "$(entry 105 1 'e["admin"].get("why")')" None
is "why omitted" "$(entry 105 1 'e["admin"]["why_omitted"]')" "too long for a comment beside the argument; see the run's log"
is argument "$(entry 105 1 'e["admin"]["argument"]')" "(record { kid = 1 : nat8 })"
end

begin "a ref holding backticks and a pipe stays inside its cell"
state edit 105 1 'e["head_branch"] = "x`|@y"'
# shellcheck disable=SC2016 # Python, with Markdown backticks
is cell "$(entry 105 1 '"ref ``x`\\|@y``)" in c["body"]')" True
end

begin "a refused dispatch with no apply job keeps its target from the title"
js record --run 123 >"$tmp/out" 2>&1; rc=$?
want_rc 0
is target "$(entry 123 1 'e["target"]')" staging
end

begin "posting outside a workflow is refused: such an entry would not count"
( unset GITHUB_ACTIONS; python3 -I "$SCRIPT" --repo o/r backfill ) >"$tmp/out" 2>&1; rc=$?
want_rc 2
out_has "entries count only when the workflow posts them"
end

world 3
begin "a body holding the token it runs with is refused, and nothing is posted"
GH_TOKEN='(record { kid = 1 : nat8 })' js record --run 105 >"$tmp/out" 2>&1; rc=$?
want_rc 2
out_has "refusing to post"
is entries "$(state keys)" ""
end

begin "--dry-run posts nothing"
js --dry-run record --run 105 >"$tmp/out" 2>&1; rc=$?
want_rc 0
out_has "--- dry run: POST repos/o/r/issues/0/comments"
is issues "$(state issues)" ""
is entries "$(state keys)" ""
end

begin "gh api: a passing server error is tried again; 404 and 403 are not, and only 404 is absence"
mkdir -p "$tmp/bin"
cat >"$tmp/bin/gh" <<'SH'
#!/bin/sh
n=$(cat "$GH_COUNT" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" >"$GH_COUNT"
case "$GH_MODE" in
  flaky) [ "$n" -ge 3 ] && { echo '{"ok": 1}'; exit 0; }; echo "gh: HTTP 502: Bad Gateway" >&2; exit 1 ;;
  down) echo "gh: HTTP 503: Service Unavailable" >&2; exit 1 ;;
  *) echo "gh: HTTP $GH_MODE" >&2; exit 1 ;;
esac
SH
chmod +x "$tmp/bin/gh"
got=$(PATH="$tmp/bin:$PATH" GH_COUNT="$tmp/count" python3 - "$SCRIPT" <<'PY'
import importlib.util, os, sys
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("j", sys.argv[1])
j = importlib.util.module_from_spec(spec); spec.loader.exec_module(j)
j.time.sleep = lambda s: None
api = j.GhApi(False)
for mode in ("flaky", "down", "404: Not Found", "403: Forbidden"):
    os.environ["GH_MODE"] = mode
    if os.path.exists(os.environ["GH_COUNT"]):
        os.remove(os.environ["GH_COUNT"])
    try:
        r = api.get("x")
        res = f"ok {r}"
    except j.ApiError as e:
        res = f"error gone={e.gone}"
    print(mode.split(":")[0], open(os.environ["GH_COUNT"]).read().strip(), res)
PY
)
is calls "$got" "$(printf "flaky 3 ok {'ok': 1}\ndown 4 error gone=False\n404 1 error gone=True\n403 1 error gone=False")"
end

begin "a server error is not taken for a missing log: nothing posted, and the next backfill journals it"
log_id=$(python3 -c 'import json,sys; print(next(j["id"] for j in json.load(open(sys.argv[1]))["jobs"] if " on " in j["name"]))' \
  "$W/repos_o_r_actions_runs_110_attempts_1_jobs_per_page_100_page_1.json")
echo "HTTP 502: Bad Gateway" >"$W/repos_o_r_actions_jobs_${log_id}_logs.error"
js record --run 110 >"$tmp/out" 2>&1; rc=$?
want_rc 2
out_has "HTTP 502"
entry 110 1 1 >/dev/null && miss "run 110 was journaled from lesser sources"
js backfill >"$tmp/out" 2>&1; rc=$?
want_rc 1
out_has "run 110: "
out_has "not journaled, try again later"
entry 110 1 1 >/dev/null && miss "the backfill journaled run 110 from lesser sources"
entry 111 1 1 >/dev/null || miss "the other runs were not journaled"
rm "$W/repos_o_r_actions_jobs_${log_id}_logs.error"
echo "HTTP 500: Internal Server Error" >"$W/repos_o_r_actions_runs_110_attempts_1.error"
js record --run 110 >"$tmp/out" 2>&1; rc=$?
want_rc 2
entry 110 1 1 >/dev/null && miss "run 110 was journaled without its attempt"
rm "$W/repos_o_r_actions_runs_110_attempts_1.error"
js backfill >"$tmp/out" 2>&1; rc=$?
want_rc 0
is "110 from the log" "$(entry 110 1 'e["admin"]["argument_from"]')" "log (Admin call)"
end

world 3
begin "two journal issues for a target (a race): the oldest is used"
python3 - "$W/state.json" <<'PY'
import json, sys
st = {"issues": [], "comments": {}, "labels": [], "writes": []}
for n in (5, 3):
    st["issues"].append({"number": n, "title": "x", "state": "open", "labels_names": ["session-canister-journal", "target:staging"], "html_url": f"u/{n}"})
json.dump(st, open(sys.argv[1], "w"))
PY
js record --run 105 >"$tmp/out" 2>&1; rc=$?
want_rc 0
is entries "$(state keys)" "3 105 1"
out_has "2 journal issues for staging; using #3"
end

echo
echo "backfill and report:"
world 4
begin "report before any entry: every finished attempt whose apply job started is missing"
js report >"$tmp/out" 2>&1; rc=$?
want_rc 1
is missing "$(grep -c '^MISSING' "$tmp/out")" 38
out_has "missing (changed nothing)	109	1"
out_lacks "	112	"
out_has "MISSING	125	1	prod"
out_lacks "	125	2"
end

begin "backfill journals every finished run of every page, each target on its issue"
js backfill >"$tmp/out" 2>&1; rc=$?
want_rc 0
is issues "$(state issues | awk '{print $1, $2, $6}')" "$(printf '1 open (staging)\n2 open (prod)')"
is entries "$(state keys | wc -l | tr -d ' ')" 41
out_has "run 112: still in_progress"
is "125 attempt 1" "$(entry 125 1 'e["admin"]["outcome_class"]')" Err
entry 125 2 1 >/dev/null && miss "the running attempt 2 of run 125 was journaled"
end

begin "report after the backfill: nothing missing"
js report --strict >"$tmp/out" 2>&1; rc=$?
want_rc 0
out_has "0 attempts whose apply job started have no journal entry; 0 without"
end

begin "a lost entry is reported, and a second backfill restores only it"
state drop 107 1
js report >"$tmp/out" 2>&1; rc=$?
want_rc 1
out_has "MISSING	107	1	staging"
# A journaled attempt is skipped before anything about it is read: an
# error reading it would otherwise fail the backfill.
echo "HTTP 502: Bad Gateway" >"$W/repos_o_r_actions_runs_103_attempts_1.error"
js backfill >"$tmp/out" 2>&1; rc=$?
rm "$W/repos_o_r_actions_runs_103_attempts_1.error"
want_rc 0
is entries "$(state keys | wc -l | tr -d ' ')" 41
is posted "$(grep -c 'journaled on' "$tmp/out")" 1
is "skipped unread" "$(grep -c 'already in the .* journal$' "$tmp/out")" 40
end

begin "backfill leaves an attempt to its own journal job while that job runs"
state drop 108 1
f="$W/repos_o_r_actions_runs_108_attempts_1_jobs_per_page_100_page_1.json"
cp "$f" "$tmp/jobs108"
python3 - "$f" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
for j in d["jobs"]:
    if j["name"] == "Journal":
        j["status"] = "in_progress"
json.dump(d, open(sys.argv[1], "w"))
PY
js backfill >"$tmp/out" 2>&1; rc=$?
want_rc 0
out_has "run 108 attempt 1: its journal job is still in_progress; left to it"
entry 108 1 1 >/dev/null && miss "the backfill posted beside a running journal job"
cp "$tmp/jobs108" "$f"
js backfill >"$tmp/out" 2>&1; rc=$?
is posted "$(grep -c 'journaled on' "$tmp/out")" 1
end

begin "an attempt without an apply job is reported, but fails the report only with --strict"
state drop 109 1
js report >"$tmp/out" 2>&1; rc=$?
want_rc 0
out_has "missing (changed nothing)	109	1"
js report --strict >"$tmp/out" 2>&1; rc=$?
want_rc 1
end

echo
echo "replay (runbook 8.10 step 2):"
world 5
js backfill >/dev/null 2>&1
begin "since T_snap, in the order the apply jobs started, each replayed, inspected or skipped"
js replay --target staging --since "$T_SNAP" >"$tmp/out" 2>&1; rc=$?
want_rc 0
got="$(grep -E '^[0-9]+\. ' "$tmp/out" | awk '{print $2, $4, $6, $8}')"
want="REPLAY admin_update_config 103 1
INSPECT admin_set_key_check 104 1
REPLAY admin_set_key_check 104 2
SKIP admin_retire_kid 105 1
SKIP admin_update_config 106 1
INSPECT admin_purge_sessions 107 1
REPLAY admin_update_config 108 1
SKIP admin_update_config 113 1
SKIP admin_update_config 114 1
REPLAY admin_purge_sessions 116 1
REPLAY admin_update_config 117 1"
is order "$got" "$want"
out_has "NOTE: the argument may be cut short"
end

begin "split: key entries for step 5, the latest allow-list for step 3, the rest for step 8"
out_has "Step 5, key checks, retirements and revocation purges, oldest first: #2 (inspect), #3 (replay), #10 (replay)"
out_has "Step 3, the allow-list: #7's \`authorized\` (the latest entry that set it and answered Ok)"
out_lacks "PENDING"
out_has "Step 8, the rest, oldest first: #6 (inspect), #7 (replay), #11 (replay)"
end

begin "quoted labels and tags are read as Candid reads them; authorized = null sets no list"
is "116 goes to" "$(grep -A2 'run 116 attempt 1' "$tmp/out" | grep 'goes to')" "   goes to: key (step 5): revocation purge"
is "117 goes to" "$(grep -A2 'run 117 attempt 1' "$tmp/out" | grep 'goes to')" "   goes to: rest (step 8)"
end

begin "a purge before T_snap that may still have been running is named, a possible revocation kept"
out_has "run 119 attempt 1 (2026-12-01T11:30:00Z, none, revocation: unknown)"
out_lacks "run 118 attempt 1 (2026"
out_lacks "run 101 attempt 1 (2026"
end

begin "a later allow-list change that failed or was cut short is pending, not chosen (text and --json)"
cp "$W/state.json" "$tmp/state6"
state edit 113 1 'e["admin"].update(argument="(record { authorized = opt vec { principal \"2vxsx-fae\" } })", outcome="call failed", outcome_class="call failed", argument_complete=True); e["reached_call"] = True'
state edit 117 1 'e["admin"].update(argument=e["admin"]["argument"][:20], argument_complete=False)'
js replay --target staging --since "$T_SNAP" >"$tmp/out" 2>&1; rc=$?
want_rc 0
out_has "Step 3, the allow-list: #7's \`authorized\` (the latest entry that set it and answered Ok)"
out_has "PENDING #8 (inspect) may have set it later: inspect it before you choose"
out_has "PENDING #11 (replay) may have set it later"
js replay --target staging --since "$T_SNAP" --json >"$tmp/out2" 2>&1
is "json pending" "$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["allow_list_from"], [(p["run_id"], p["verdict"]) for p in d["allow_list_pending"]])' "$tmp/out2")" \
  "108 [(113, 'inspect'), (117, 'replay')]"
cp "$tmp/state6" "$W/state.json"
end

begin "a possibly running purge with a cut-short argument says so, with its entry (text and --json)"
js replay --target staging --since "$T_SNAP" >"$tmp/out" 2>&1; rc=$?
out_has "run 119 attempt 1 (2026-12-01T11:30:00Z, none, revocation: unknown)"
out_has "the journal holds only part of its argument"
js replay --target staging --since "$T_SNAP" --json >"$tmp/out2" 2>&1
is "json purge" "$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); p=d["purges_maybe_running_at_t_snap"][0]; print(p["run_id"], p["argument_complete"], p["revocation"], bool(p["comment"]))' "$tmp/out2")" \
  "119 False unknown True"
end

begin "a purge before T_snap missing from the journal is a warning too, and exit 1"
cp "$W/state.json" "$tmp/state5"
state drop 118 1
js replay --target staging --since "$T_SNAP" >"$tmp/out3" 2>&1; rc=$?
want_rc 1
grep -q "run 118 attempt 1" "$tmp/out3" || miss "no warning for run 118"
cp "$tmp/state5" "$W/state.json"
end

begin "a forged entry or marker by another author is ignored: no verdict, no hidden gap"
state forge 108 1 mallory Err
js replay --target staging --since "$T_SNAP" >"$tmp/out3" 2>&1; rc=$?
want_rc 0
is "108 still" "$(grep -E '^[0-9]+\. ' "$tmp/out3" | grep 'run 108 ' | awk '{print $2}')" REPLAY
grep -q "by mallory carries a journal marker; ignored" "$tmp/out3" || miss "no warning about the forged comment"
state drop 117 1
state forge 117 1 mallory none
js report >"$tmp/out3" 2>&1; rc=$?
want_rc 1
grep -q "MISSING	117	1" "$tmp/out3" || miss "the forged marker hid run 117"
cp "$tmp/state5" "$W/state.json"
end

begin "T_snap in Unix nanoseconds, as the IC prints it, picks the same entries"
js replay --target staging --since 1796126400000000000 >"$tmp/out2" 2>&1; rc=$?
want_rc 0
is same "$(grep -E '^[0-9]+\. ' "$tmp/out2")" "$(grep -E '^[0-9]+\. ' "$tmp/out")"
end

begin "an entry in T_snap's second (GitHub gives seconds) is kept and flagged"
cp "$W/state.json" "$tmp/state7"
state edit 105 1 'e["started_at"] = "2026-12-01T11:59:59Z"'
js replay --target staging --since 1796126399500000000 >"$tmp/out" 2>&1; rc=$?
out_has "admin_retire_kid  run 105 attempt 1"
out_has "started within a second of T_snap"
cp "$tmp/state7" "$W/state.json"
end

begin "an Ok purge in T_snap's second does not clear the purges before it"
cp "$W/state.json" "$tmp/state7"
state edit 118 1 'e["started_at"] = "2026-12-01T11:59:59Z"'
js replay --target staging --since 1796126399500000000 >"$tmp/out" 2>&1; rc=$?
out_has "run 119 attempt 1 (2026-12-01T11:30:00Z, none, revocation: unknown)"
out_has "run 101 attempt 1 (2026"
cp "$tmp/state7" "$W/state.json"
end

begin "T_snap in nanoseconds keeps its fraction of a second"
js replay --target staging --since 1796126399500000000 --json >"$tmp/out" 2>&1
is t_snap "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["t_snap"])' "$tmp/out")" "2026-12-01T11:59:59.500000+00:00"
end

begin "a run title with a line break is printed on one line (report and replay)"
cp "$W/state.json" "$tmp/state7"
cp "$W"/*runs_per_page_100_page_* "$tmp/"
python3 -c 'import json,sys
for f in sys.argv[1:]:
    d = json.load(open(f))
    for r in d["workflow_runs"]:
        if r["id"] == 105:
            r["display_title"] += "\n::error::forged\r\u2028x"
    json.dump(d, open(f, "w"))' "$W"/*runs_per_page_100_page_*
state drop 105 1
js report >"$tmp/out" 2>&1; rc=$?
want_rc 1
js replay --target staging --since "$T_SNAP" >>"$tmp/out" 2>&1
grep -q '^::' "$tmp/out" && miss "a line of the output starts with ::"
python3 -c 'import sys; t=open(sys.argv[1], encoding="utf-8").read(); sys.exit("\r" in t or "\u2028" in t)' "$tmp/out" || miss "a control character reached the output"
out_has "(record { kid = 1 : nat8 }) ::error::forged  x"
for f in "$tmp"/*runs_per_page_100_page_*; do cp "$f" "$W/"; done
cp "$tmp/state7" "$W/state.json"
end

begin "a run missing from the journal, last updated in T_snap's second, is a gap"
cp "$W/state.json" "$tmp/state7"
cp "$W"/*runs_per_page_100_page_* "$tmp/"
python3 -c 'import json,sys
for f in sys.argv[1:]:
    d = json.load(open(f))
    for r in d["workflow_runs"]:
        if r["id"] == 105:
            r["updated_at"] = "2026-12-01T11:59:59Z"
    json.dump(d, open(f, "w"))' "$W"/*runs_per_page_100_page_*
state drop 105 1
js replay --target staging --since 1796126399500000000 >"$tmp/out" 2>&1; rc=$?
want_rc 1
out_has "run 105 attempt 1: staging: admin_retire_kid"
for f in "$tmp"/*runs_per_page_100_page_*; do cp "$f" "$W/"; done
cp "$tmp/state7" "$W/state.json"
end

# Its outcome may have been edited too: an edited Ok purge does not clear the
# purges before it (101) as done.
begin "an edited purge before T_snap is kept among those that may have been running, flagged (text and --json)"
cp "$W/state.json" "$tmp/state7"
state edit 118 1 'c["updated_at"] = "2026-12-22T00:00:00Z"'
js replay --target staging --since "$T_SNAP" >"$tmp/out" 2>&1; rc=$?
out_has "run 118 attempt 1 (2026-12-01T11:00:00Z, Ok"
out_has "its comment was edited after it was posted"
js replay --target staging --since "$T_SNAP" --json >"$tmp/out2" 2>&1
is "json" "$(python3 -c 'import json,sys; print([(p["run_id"], p["edited"], p["revocation"]) for p in json.load(open(sys.argv[1]))["purges_maybe_running_at_t_snap"]])' "$tmp/out2")" \
  "[(101, False, 'yes'), (118, True, 'no'), (119, False, 'unknown')]"
out_has "run 118 attempt 1 (2026-12-01T11:00:00Z, Ok, revocation: no)"
cp "$tmp/state7" "$W/state.json"
end

begin "an edited Ok purge does not vouch that the purges before it are journaled"
cp "$W/state.json" "$tmp/state7"
state drop 101 1
state edit 118 1 'c["updated_at"] = "2026-12-22T00:00:00Z"'
js replay --target staging --since "$T_SNAP" >"$tmp/out" 2>&1; rc=$?
want_rc 1
out_has "run 101 attempt 1"
cp "$tmp/state7" "$W/state.json"
end

begin "an entry edited out of the list (its mode changed) is named, and replay is not done"
cp "$W/state.json" "$tmp/state7"
state edit 108 1 'e["mode"] = "deploy"; c["updated_at"] = "2026-12-22T00:00:00Z"'
js replay --target staging --since "$T_SNAP" >"$tmp/out" 2>&1; rc=$?
want_rc 1
out_lacks "admin_update_config  run 108 attempt 1"
out_has "run 108 attempt 1, posted after T_snap: it may belong in the list"
js replay --target staging --since "$T_SNAP" --json >"$tmp/out2" 2>&1; rc=$?
want_rc 1
is json "$(python3 -c 'import json,sys; print([(x["run_id"], x["after_t_snap"]) for x in json.load(open(sys.argv[1]))["edited_not_listed"]])' "$tmp/out2")" "[(108, True)]"
cp "$tmp/state7" "$W/state.json"
end

begin "a run list shorter than the workflow's count fails, rather than vouch for the journal"
f="$(cd "$W" && printf '%s\n' *runs_per_page_1.json)"
cp "$W/$f" "$tmp/count"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d["total_count"] += 1; json.dump(d, open(sys.argv[1], "w"))' "$W/$f"
js replay --target staging --since "$T_SNAP" >"$tmp/out" 2>&1; rc=$?
want_rc 2
out_has "the run list is incomplete"
js report >"$tmp/out" 2>&1; rc=$?
want_rc 2
cp "$tmp/count" "$W/$f"
end

begin "an attempt missing from the journal since T_snap is a warning, and exit 1"
state drop 108 1
js replay --target staging --since "$T_SNAP" >"$tmp/out" 2>&1; rc=$?
want_rc 1
out_has "WARNING: runs of this target since T_snap with no journal entry"
out_has "run 108 attempt 1"
end

begin "--json carries the same verdicts"
js backfill >/dev/null 2>&1
js replay --target staging --since "$T_SNAP" --json >"$tmp/out" 2>&1; rc=$?
want_rc 0
is verdicts "$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(" ".join(p["verdict"] for p in d["entries"]))' "$tmp/out")" \
  "replay inspect replay skip skip inspect replay skip skip replay replay"
is "allow-list from" "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["allow_list_from"])' "$tmp/out")" 108
end

echo
echo "the workflows:"
cat >"$tmp/wf.py" <<'PY'
import sys, yaml
wf = yaml.safe_load(open(sys.argv[1]))
jobs = wf["jobs"]
problems = []
j = jobs.get("journal")
if not j:
    problems.append("no journal job")
else:
    if "environment" in j:
        problems.append("the journal job has an environment")
    if j.get("permissions") != {"contents": "read", "actions": "read", "issues": "write"}:
        problems.append(f"journal permissions {j.get('permissions')}")
    if j.get("if") != "always()":
        problems.append("the journal job does not run always()")
    if set(j.get("needs", [])) != {"release", "apply"}:
        problems.append("the journal job does not follow the apply job")
    if "secrets." in yaml.safe_dump(j) or "vars." in yaml.safe_dump(j):
        problems.append("the journal job reads secrets or environment variables")
a = jobs["apply"]
names = [s["name"] for s in a["steps"]]
if names[-1] != "Hand the record to the journal" or names[-2] != "Remove the controller identity":
    problems.append(f"the apply job's last steps are {names[-2:]}")
up = a["steps"][-1]
if up.get("if") != "always()" or up["with"]["path"] != "${{ runner.temp }}/journal/":
    problems.append("the upload step")
if up.get("continue-on-error") is not True:
    problems.append("the upload step can fail the apply job (a re-run of failed jobs would repeat the call)")
for s in a["steps"]:
    rec = (s.get("env") or {}).get("SESSION_CANISTER_RECORD")
    if rec and rec != "${{ runner.temp }}/journal/record.jsonl":
        problems.append(f"{s['name']}: record at {rec}")
    if "CONTROLLER_PEM" in (s.get("env") or {}) and s["name"] != "Load the controller identity":
        problems.append(f"{s['name']} sees the key")
for job in ("release", "apply"):
    for s in jobs[job]["steps"]:
        keys = list((s.get("env") or {}).keys())
        if "ARGUMENT" in keys and keys[-1] != "ARGUMENT":
            problems.append(f"{s['name']}: ARGUMENT is not the last env key (the log-only journal could not tell where it ends)")
c = yaml.safe_load(open(sys.argv[2]))
for name, job in c["jobs"].items():
    if "environment" in job:
        problems.append(f"check workflow job {name} has an environment")
    if job.get("permissions", {}).get("issues") == "write" and "workflow_dispatch" not in str(job.get("if")):
        problems.append(f"check workflow job {name} writes issues outside a dispatch")
print("\n".join(problems))
PY
# The workflows' own commands, run as they are written (options and all),
# against the fixtures.
cat >"$tmp/step.py" <<'PY'
import sys, yaml
for path in sys.argv[2:]:
    for job in yaml.safe_load(open(path))["jobs"].values():
        for st in job.get("steps", []):
            if st.get("name") == sys.argv[1]:
                sys.stdout.write(st["run"])
                sys.exit(0)
sys.exit(1)
PY
step_body() { python3 "$tmp/step.py" "$1" "$WORKFLOW" "$CHECK_WORKFLOW" | sed "s#scripts/session-canister-journal.py#$SCRIPT --fixtures $W#"; }
if python3 -c 'import yaml' 2>/dev/null; then
  world 6
  for st in "Append to the admin journal" "Post the missing entries" "Report attempts with no journal entry"; do
    begin "the workflow step \"$st\" runs as written"
    step_body "$st" >"$tmp/step.sh" || miss "no such step"
    ( env -i PATH="$PATH" GITHUB_REPOSITORY=o/r GITHUB_RUN_ID=103 GITHUB_RUN_ATTEMPT=1 GITHUB_ACTIONS=true \
        RUNNER_TEMP="$tmp" GITHUB_STEP_SUMMARY="$tmp/summary" GH_TOKEN=unused bash -e "$tmp/step.sh" ) >"$tmp/out" 2>&1; rc=$?
    want_rc 0
    out_lacks "unrecognized arguments"
    end
  done
  begin "the release job refuses an argument too long for the journal, before anything else"
  python3 "$tmp/step.py" "Check the inputs" "$WORKFLOW" >"$tmp/inputs.sh"
  long="(record { idle_timeout_secs = opt 5 /* $(printf '\\%.0s' {1..8200}) */ })"
  for case in "ok:(record {})" "long:$long"; do
    ( env -i PATH="$PATH" TAG=v1.2.3 TARGET=staging MODE=admin METHOD=admin_update_config \
        ARGUMENT="${case#*:}" GITHUB_OUTPUT="$tmp/gh-out" bash -e "$tmp/inputs.sh" ) >"$tmp/out" 2>&1; rc=$?
    if [ "${case%%:*}" = ok ]; then want_rc 0; else want_rc 1; out_has "longer than the admin journal can hold"; fi
  done
  end
  begin "the release job refuses an argument with a line starting ##[ (the log's step markers), and only that"
  for case in 'ok:(record { idle_timeout_secs = opt 5 // ##[endgroup] mid-line
})' 'ok:(record { idle_timeout_secs = opt 5 /*
 ##[endgroup] indented */ })' 'bad:(record { idle_timeout_secs = opt 5 /*
##[endgroup]
*/ })'; do
    ( env -i PATH="$PATH" TAG=v1.2.3 TARGET=staging MODE=admin METHOD=admin_update_config \
        ARGUMENT="${case#*:}" GITHUB_OUTPUT="$tmp/gh-out" bash -e "$tmp/inputs.sh" ) >"$tmp/out" 2>&1; rc=$?
    if [ "${case%%:*}" = ok ]; then want_rc 0; else want_rc 1; out_has "which the job log would read as the runner's own markers"; fi
  done
  end
  begin "the release job refuses any argument in deploy mode"
  for case in "ok:" "bad:(record {})" "bad: "; do
    ( env -i PATH="$PATH" TAG=v1.2.3 TARGET=staging MODE=deploy METHOD=none \
        ARGUMENT="${case#*:}" GITHUB_OUTPUT="$tmp/gh-out" bash -e "$tmp/inputs.sh" ) >"$tmp/out" 2>&1; rc=$?
    if [ "${case%%:*}" = ok ]; then want_rc 0; else want_rc 1; out_has "deploy mode takes no argument"; fi
  done
  end
  begin "the release job refuses an argument line shaped like an env key (two spaces, NAME:), and only that"
  for case in 'ok:(record { idle_timeout_secs = opt 5 /*
   NOTE: three spaces
  note: lower case */ })' 'bad:(record { idle_timeout_secs = opt 5 /*
  REQUESTER: mallory
*/ })'; do
    ( env -i PATH="$PATH" TAG=v1.2.3 TARGET=staging MODE=admin METHOD=admin_update_config \
        ARGUMENT="${case#*:}" GITHUB_OUTPUT="$tmp/gh-out" bash -e "$tmp/inputs.sh" ) >"$tmp/out" 2>&1; rc=$?
    if [ "${case%%:*}" = ok ]; then want_rc 0; else want_rc 1; out_has "shaped like an env key"; fi
  done
  end
fi

begin "the journal job: no environment, read the run and write issues only, after every apply job"
if python3 -c 'import yaml' 2>/dev/null; then
  probs="$(python3 "$tmp/wf.py" "$WORKFLOW" "$CHECK_WORKFLOW")"
  [ -z "$probs" ] || miss "$probs"
elif [ -n "${CI:-}" ]; then
  miss "PyYAML missing: the workflow checks cannot run"
else
  echo "        (PyYAML missing: skipped)"
fi
end

echo
echo "  $pass passed, $fail failed"
[ "$fail" -eq 0 ]
