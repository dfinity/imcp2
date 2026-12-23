#!/usr/bin/env python3
"""The session canister's admin journal, kept on GitHub issues.

Every attempt of .github/workflows/deploy-session-canister.yml, deploy or
admin, gets one comment on its target's journal issue, "session-canister admin
journal (<target>)", labelled `session-canister-journal` and `target:<target>`.
The comment holds the record a human reads (a table, the whole argument, the
canister's reply) and the same record as a fenced JSON block that this script
reads back. Unlike the run's summaries, which expire with the repository's log
retention, the comments stay: the runbook (docs/shared-sessions-operations.md,
2.3 and 8.10) names them the journal's durable copy.

Commands (REST only, through `gh api`):

  record   --run ID [--attempt N]
           Journals attempts 1..N of one run (N: the run's latest attempt)
           that have no entry yet. The workflow's journal job runs this.
  backfill [--target T]
           The same for every run of the workflow (every page of the list).
  report   [--target T] [--strict]
           Lists the attempts that have no entry. Exits 1 if one whose apply
           job started has none (with --strict, if any has none).
  replay   --target T --since T_SNAP
           Prints the journal entries since T_SNAP as runbook 8.10 step 2
           picks them: in the order their apply jobs started, each marked
           replay, inspect or skip, and split into the key entries (step 5),
           the allow-list (step 3) and the rest (step 8).
  show     --run ID [--attempt N]
           Prints the entries of attempts 1..N as record would build them,
           journaled or not, and posts nothing.

Where an entry's data comes from, best first: the record the apply job hands
over (artifact session-canister-journal-<attempt>: request.json, written by
"Record the request", and record.jsonl, written by
scripts/deploy-session-canister.sh), then the job's log (an attempt from before
the artifact existed, or whose runner was lost before it could upload), then
the run itself (its jobs and steps, its title). The entry says which
(`sources`), and whether the argument is known whole (`argument_complete`):
a run title cuts a long argument short.

Only comments by the workflows' bot (TRUSTED_AUTHORS) whose JSON matches
their first-line marker are entries; record and backfill therefore post only
from a workflow (the journal job; session-canister-journal-check.yml,
dispatched with backfill).

Nothing secret reaches an entry: it holds named fields only, read from the
places above (the log masks secrets), and a body that holds the token this
script runs with, or anything shaped like a private key, is refused.

Options: --repo OWNER/NAME (default $GITHUB_REPOSITORY, else dfinity/imcp2),
--dry-run (read, but post nothing: print what would be posted), --json
(replay, show: JSON instead of text), --fixtures DIR (tests: answer the API
from files, see scripts/session-canister-journal.test.sh).
"""

from __future__ import annotations

import argparse
import datetime as dt
import io
import json
import os
import re
import subprocess
import sys
import time
import zipfile

WORKFLOW = "deploy-session-canister.yml"
LABEL = "session-canister-journal"
TARGETS = ("staging", "prod")
SCHEMA = "session-canister-journal/1"
# The first line of every journal comment: only there, so that a marker
# quoted in an argument or a reply cannot pass for an entry.
MARKER_RE = re.compile(r"\A<!-- session-canister-journal run=(\d+) attempt=(\d+) -->\n")
ADMIN_METHODS = (
    "admin_update_config",
    "admin_set_key_check",
    "admin_retire_kid",
    "admin_purge_sessions",
)
# The env lines of the job log this script reads; no other.
LOG_ENV_KEYS = (
    "TARGET",
    "MODE",
    "CANISTER_ID",
    "METHOD",
    "ARGUMENT",
    "TAG",
    "COMMIT",
    "SHA256",
    "REQUESTER",
)
MAX_COMMENT = 65000  # GitHub refuses a comment body over 65536 characters


class Fail(Exception):
    pass


def die(msg: str) -> None:
    raise Fail(msg)


def warn(msg: str) -> None:
    print(f"session-canister-journal: warning: {msg}", file=sys.stderr)


# ------------------------------------------------------------------ the API --


class GhApi:
    """The REST API, through `gh api`. GraphQL is never used."""

    def __init__(self, dry_run: bool):
        self.dry_run = dry_run

    def _run(self, args: list[str], body: dict | None = None) -> bytes:
        cmd = ["gh", "api", *args]
        inp = None
        if body is not None:
            cmd += ["--input", "-"]
            inp = json.dumps(body).encode()
        # A server error or a dropped connection is tried again, a few times,
        # before it counts: an attempt journaled from what a passing outage
        # left readable would be marked journaled for good.
        for delay in (2, 5, 15, None):
            p = subprocess.run(cmd, input=inp, capture_output=True)
            if p.returncode == 0:
                return p.stdout
            err = p.stderr.decode(errors="replace").strip()
            # (A write tried again may land twice; readers keep the first
            # entry of an attempt.)
            if delay is None or not TRANSIENT.search(err):
                raise ApiError(args[-1] if args else "?", err)
            time.sleep(delay)
        raise AssertionError("unreachable")

    def get(self, path: str):
        return json.loads(self._run([path]) or b"null")

    def get_bytes(self, path: str) -> bytes:
        return self._run([path])

    def send(self, method: str, path: str, body: dict):
        if self.dry_run:
            print(f"--- dry run: {method} {path}")
            print(body.get("body", json.dumps(body, indent=2)))
            print("--- end")
            return None
        return json.loads(self._run(["-X", method, path], body) or b"null")


TRANSIENT = re.compile(r"HTTP 5\d\d|HTTP 429|timeout|timed out|connection reset|EOF|TLS handshake|no such host", re.I)


class ApiError(Exception):
    def __init__(self, path: str, msg: str):
        super().__init__(f"{path}: {msg}")
        self.path = path
        self.msg = msg

    @property
    def gone(self) -> bool:
        """The source does not exist, or no longer: expired logs and
        artifacts (404, 410). Any other failure is not taken for absence."""
        return bool(re.search(r"HTTP 40[4]|HTTP 410", self.msg))


class FixtureApi:
    """Answers GETs from files, for the tests: the path, with every character
    outside [A-Za-z0-9._-] replaced by `_`, under DIR (a .json, or a raw file
    for logs and zips). Writes go to DIR/state.json, which later GETs of
    issues and comments read, so that one test can run the script twice."""

    def __init__(self, root: str, dry_run: bool):
        self.root = root
        self.dry_run = dry_run
        self.state_path = os.path.join(root, "state.json")
        if os.path.exists(self.state_path):
            with open(self.state_path) as f:
                self.state = json.load(f)
        else:
            self.state = {"issues": [], "comments": {}, "labels": [], "writes": []}

    def _save(self):
        with open(self.state_path, "w") as f:
            json.dump(self.state, f, indent=1)

    @staticmethod
    def _name(path: str) -> str:
        return re.sub(r"[^A-Za-z0-9._-]", "_", path)

    def _file(self, path: str) -> str:
        return os.path.join(self.root, self._name(path))

    @staticmethod
    def _error(f: str):
        # DIR/<name>.error holds the error that GET answers, for the tests.
        if os.path.exists(f + ".error"):
            with open(f + ".error") as fh:
                raise ApiError(os.path.basename(f), fh.read().strip())

    def get(self, path: str):
        m = re.match(r"repos/[^/]+/[^/]+/issues\?(.*)$", path)
        if m:
            q = dict(kv.split("=", 1) for kv in m.group(1).split("&"))
            want = set(q.get("labels", "").split(","))
            page = int(q.get("page", "1"))
            hits = [i for i in self.state["issues"] if want <= set(i["labels_names"])]
            hits.sort(key=lambda i: i["number"])
            return hits[(page - 1) * 100 : page * 100]
        m = re.match(r"repos/[^/]+/[^/]+/issues/(\d+)/comments\?(.*)$", path)
        if m:
            q = dict(kv.split("=", 1) for kv in m.group(2).split("&"))
            page = int(q.get("page", "1"))
            return self.state["comments"].get(m.group(1), [])[(page - 1) * 100 : page * 100]
        f = self._file(path)
        self._error(f)
        if os.path.exists(f + ".json"):
            with open(f + ".json") as fh:
                return json.load(fh)
        raise ApiError(path, "HTTP 404: Not Found (fixture " + self._name(path) + ".json)")

    def get_bytes(self, path: str) -> bytes:
        f = self._file(path)
        self._error(f)
        if os.path.exists(f):
            with open(f, "rb") as fh:
                return fh.read()
        raise ApiError(path, "HTTP 404: Not Found (fixture " + self._name(path) + ")")

    def send(self, method: str, path: str, body: dict):
        self.state["writes"].append({"method": method, "path": path})
        if self.dry_run:
            print(f"--- dry run: {method} {path}")
            print(body.get("body", json.dumps(body, indent=2)))
            print("--- end")
            self._save()
            return None
        if re.match(r"repos/[^/]+/[^/]+/labels$", path):
            if body["name"] in self.state["labels"]:
                self._save()
                raise ApiError(path, "HTTP 422: already_exists")
            self.state["labels"].append(body["name"])
            self._save()
            return {"name": body["name"]}
        if re.match(r"repos/[^/]+/[^/]+/issues$", path):
            n = 1 + max([i["number"] for i in self.state["issues"]] + [0])
            issue = {
                "number": n,
                "title": body["title"],
                "state": "open",
                "labels": [{"name": x} for x in body.get("labels", [])],
                "labels_names": body.get("labels", []),
                "html_url": f"https://github.com/o/r/issues/{n}",
            }
            self.state["issues"].append(issue)
            self._save()
            return issue
        m = re.match(r"repos/[^/]+/[^/]+/issues/(\d+)/comments$", path)
        if m:
            cs = self.state["comments"].setdefault(m.group(1), [])
            c = {
                "id": 1000 + sum(len(v) for v in self.state["comments"].values()),
                "body": body["body"],
                "user": {"login": "github-actions[bot]"},
                "created_at": "2026-12-22T17:00:00Z",
                "updated_at": "2026-12-22T17:00:00Z",
                "html_url": f"https://github.com/o/r/issues/{m.group(1)}#c",
            }
            cs.append(c)
            self._save()
            return c
        m = re.match(r"repos/[^/]+/[^/]+/issues/(\d+)$", path)
        if m:
            for i in self.state["issues"]:
                if str(i["number"]) == m.group(1):
                    i.update({k: v for k, v in body.items() if k in ("state", "state_reason")})
            self._save()
            return {}
        self._save()
        return {}


def get_pages(api, path: str, key: str | None = None) -> list:
    """Every item of a paged list: per_page=100&page=N until a short page.
    (gh's --paginate can stop after the first page.)"""
    sep = "&" if "?" in path else "?"
    out: list = []
    page = 1
    while True:
        res = api.get(f"{path}{sep}per_page=100&page={page}")
        items = res.get(key, []) if key else res
        if not isinstance(items, list):
            die(f"unexpected reply from {path}")
        out.extend(items)
        if len(items) < 100:
            return out
        page += 1


# ------------------------------------------------------------- the entries --


def outcome_class(outcome: str | None) -> str:
    """The class of an admin Outcome row, as runbook 8.10 step 2 reads it."""
    if not outcome:
        return "none"
    for cls in ("Ok", "Err", "submitted", "call failed", "unrecognized reply", "refused before the call"):
        if outcome == cls or outcome.startswith(cls + " ") or outcome.startswith(cls + ":") or outcome.startswith(cls + ";"):
            return cls
    return "other"


TS_RE = re.compile(r"^\ufeff?\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z ?")
ENV_RE = re.compile(r"^  ([A-Z][A-Z0-9_]*): ?(.*)$")
VERBATIM_START = re.compile(r"^::stop-commands::(\S+)$")


def parse_log(text: str) -> dict:
    """What a job log of the apply job says: the env of its steps (the keys in
    LOG_ENV_KEYS only) and the lines scripts/deploy-session-canister.sh prints.
    Best effort, for attempts with no record of their own."""
    # LF only: str.splitlines() also breaks at U+2028 and the like, which an
    # argument may hold (in a Candid comment, say).
    lines = [TS_RE.sub("", l) for l in text.split("\n")]
    # The runner's step markers come in pairs. A ##[endgroup] with no group
    # open, or a ##[group] inside one, is an argument's line (an env value
    # shown in a step's header): then where the header ends is not sure, and
    # neither is anything read after it. (The workflow refuses such
    # arguments; older runs might hold one.)
    depth, ambiguous = 0, False
    for l in lines:
        if l.startswith("##[group]"):
            ambiguous |= depth > 0
            depth = 1
        elif l.startswith("##[endgroup]"):
            ambiguous |= depth == 0
            depth = 0
    out: dict = {"env": {}}
    in_env = False
    # Between ##[group] and ##[endgroup] the runner prints a step's header
    # (its script, its env): never the script's own output, though an env
    # value (an argument) may look like it.
    in_group = False
    # A step's env shows ARGUMENT whole only where no line shaped like an env
    # key follows it in the same header: such a line is either the next key
    # or a line of the argument, and which one the log cannot say. Hence,
    # per header: each ARGUMENT value and whether it is so known whole; and
    # the keys shown after ARGUMENT, which may be argument text, kept apart.
    args: list[list] = []  # [value, whole]
    after_arg: dict = {}
    group_arg: list | None = None
    i = 0
    n = len(lines)

    def end_group(closed: bool) -> None:
        nonlocal group_arg
        if group_arg is not None and not closed:
            group_arg[1] = False
        group_arg = None

    def env_argument() -> str | None:
        return next((v for v, whole in args if whole), None)

    def verbatim(start: int, expect: str | None = None) -> tuple[str | None, int, bool]:
        """The text of the block that starts at `start`, the line after it,
        and whether the text is surely whole. The block ends at the line
        `::<token>::` of its own token. GitHub masks the token in the log
        (`***`), and a line of the text reading `::***::` would then end it
        early, and what follows (a `result (…):` line, say) would be text of
        the argument: a masked block is whole only if it is `expect`, the
        value the step's env shows (never without one)."""
        m = VERBATIM_START.match(lines[start]) if start < n else None
        if m:
            end = f"::{m.group(1)}::"
            j = start + 1
            body = []
            while j < n and lines[j] != end:
                body.append(lines[j])
                j += 1
            if j < n:
                text = "\n".join(body)
                if m.group(1) != "***":
                    whole = True
                else:
                    whole = expect is not None and text == expect
                return text, j + 1, whole
        return None, start, False

    while i < n:
        line = lines[i]
        if line.startswith("##[group]"):
            end_group(closed=False)
            in_group, in_env = True, False
            i += 1
            continue
        if line.startswith("##[endgroup]"):
            end_group(closed=True)
            in_group = in_env = False
            i += 1
            continue
        if in_group and line == "env:":
            in_env = True
            i += 1
            continue
        if in_env:
            m = ENV_RE.match(line)
            if m:
                if group_arg is not None:
                    # Something shaped like a key after ARGUMENT: its value
                    # may stop short here.
                    group_arg[1] = False
                if m.group(1) in LOG_ENV_KEYS:
                    # A value of several lines goes on on lines without the
                    # two-space indent of a key.
                    val = [m.group(2)]
                    j = i + 1
                    while j < n and not ENV_RE.match(lines[j]) and not lines[j].startswith("##["):
                        val.append(lines[j])
                        j += 1
                    value = "\n".join(val)
                    if m.group(1) == "ARGUMENT":
                        group_arg = [value, True]
                        args.append(group_arg)
                    elif group_arg is not None:
                        after_arg.setdefault(m.group(1), value)
                    else:
                        out["env"].setdefault(m.group(1), value)
                    i = j
                    continue
                i += 1
                continue
            in_env = False
        if in_group:
            i += 1
            continue
        m = re.match(r"^calling (admin_\w+) on (\S+) \(module ([0-9a-f]{64}|none)\) as (\S+) with:$", line)
        if m:
            out["called"] = True
            out["method"] = m.group(1)
            out["canister_id"] = m.group(2)
            out["installed_module"] = m.group(3)
            # A call starts afresh: nothing read before it is its result.
            for k in ("outcome", "reply", "argument", "argument_whole"):
                out.pop(k, None)
            arg, i, whole = verbatim(i + 1, env_argument())
            if arg is not None:
                out["argument"] = arg
                out["argument_whole"] = whole
            if arg is None or not whole:
                # Cut short, or never ended: what follows may be the rest of
                # the argument (another call, a result), so nothing after it
                # is read.
                out["framing_uncertain"] = True
                break
            continue
        m = re.match(r"^result \((.*)\):$", line)
        if m and not out.get("argument_whole"):
            # A result counts only right after a call block known whole.
            i += 1
            continue
        if m:
            out["outcome"] = m.group(1)
            reply, i, _ = verbatim(i + 1)
            if reply is not None:
                out["reply"] = reply
            # The call's last words: what the reply's block holds past a
            # masked token's look-alike is never read as more output.
            break
        if VERBATIM_START.match(line):
            # A block no call or result line opened (icp's stderr, a
            # diagnostic): skipped whole if its end is sure; else its text
            # may run on past where it seems to end, and nothing after it is
            # read.
            text, j, whole = verbatim(i)
            if text is None or not whole:
                out["framing_uncertain"] = True
                break
            i = j
            continue
        m = re.match(r"^canister (\S+): module ([0-9a-f]{64}|none); deploying ([0-9a-f]{64}) as \S+$", line)
        if m:
            out["canister_id"] = m.group(1)
            out["module_before"] = m.group(2)
            out["module_to_install"] = m.group(3)
        m = re.match(r"^snapshot ([0-9a-f]+) taken$", line)
        if m:
            out["snapshot_id"] = m.group(1)
        if re.match(r"^module [0-9a-f]{64} is already installed", line):
            # Not the outcome yet: the canister may still be started, and
            # the smoke test must pass; its get_status line says it did.
            out["already_installed"] = True
        m = re.match(r"^upgraded \S+: \S+ -> ([0-9a-f]{64})$", line)
        if m:
            out["module_after"] = m.group(1)
            out["deploy_outcome"] = "upgraded and running"
        if line.startswith("deploy-session-canister: "):
            msg = line[len("deploy-session-canister: ") :]
            out["error"] = msg
            if "failed once" in msg and "being stopped" in msg:
                out["deploy_outcome"] = "failed; see the log"
            if re.search(r"has \d+ snapshots;|snapshot of \S+ has an id this script does not recognize", msg):
                out["deploy_outcome"] = "refused before the stop: " + msg
            if re.search(r"the argument does not match the interface|is not the interface of the module", msg):
                out["refused"] = msg
        m = re.match(r"^get_status: (.*)$", line)
        if m:
            out["get_status"] = m.group(1)
            if out.get("already_installed") and "deploy_outcome" not in out:
                out["deploy_outcome"] = "already installed; nothing upgraded"
        i += 1
    end_group(closed=False)
    # The keys shown after ARGUMENT are the step's own only if the argument
    # is known to hold no line shaped like a key (one header shows it whole);
    # else they may be its text, and are left out.
    whole_arg = env_argument()
    if whole_arg is not None:
        out["env"]["ARGUMENT"] = whole_arg
        for k, v in after_arg.items():
            out["env"].setdefault(k, v)
        out["env_argument_whole"] = True
    elif args:
        out["env"]["ARGUMENT"] = args[0][0]
        out["env_argument_whole"] = False
    if ambiguous:
        out["framing_uncertain"] = True
        out["argument_whole"] = False
        out["env_argument_whole"] = False
    if out.get("framing_uncertain"):
        # Nothing read after the block counts, and a refusal or failure read
        # before it is not the call's last word.
        for k in ("outcome", "reply", "refused", "deploy_outcome"):
            out.pop(k, None)
    return out


def read_record(blob: bytes) -> dict:
    """request.json and record.jsonl from the artifact's zip."""
    rec: dict = {}
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        names = z.namelist()
        if "request.json" in names:
            rec["request"] = json.loads(z.read("request.json"))
        if "record.jsonl" in names:
            # LF only (a JSON string may hold U+2028); a row cut short (the
            # runner lost while writing it) ends the rows read, and keeps
            # those before it and the request.
            rows = []
            for line in z.read("record.jsonl").split(b"\n"):
                if not line.strip():
                    continue
                try:
                    rows.append(json.loads(line.decode()))
                except (ValueError, UnicodeDecodeError):
                    rec["rows_cut"] = True
                    break
            rec["rows"] = rows
    return rec


def apply_job_of(jobs: list[dict], attempt: int | None = None) -> dict | None:
    """The apply job that ran in this attempt. A re-run of failed jobs only
    can list, under the new attempt, a job that ran in an earlier one: that
    one belongs to the earlier attempt's entry."""
    hits = [
        j
        for j in jobs
        if re.match(r"^(deploy|admin) on (staging|prod)$", j.get("name", ""))
        and (attempt is None or j.get("run_attempt", attempt) == attempt)
    ]
    return hits[-1] if hits else None


def step(job: dict | None, name: str) -> dict | None:
    for s in (job or {}).get("steps") or []:
        if s.get("name") == name:
            return s
    return None


def reached(job: dict | None, name: str) -> bool:
    """Whether the job started the step: it ran, or is running, or a lost
    runner left it unfinished; not skipped, not still queued."""
    s = step(job, name)
    if not s:
        return False
    if s.get("conclusion") == "skipped":
        return False
    return s.get("status") in ("in_progress", "completed") or bool(s.get("started_at"))


def build_entry(api, repo: str, run: dict, attempt: int, now: str) -> dict:
    run_id = run["id"]
    try:
        att = api.get(f"repos/{repo}/actions/runs/{run_id}/attempts/{attempt}")
    except ApiError as e:
        if not e.gone:
            raise
        att = run if run.get("run_attempt") == attempt else {}
    jobs = get_pages(api, f"repos/{repo}/actions/runs/{run_id}/attempts/{attempt}/jobs", "jobs")
    job = apply_job_of(jobs, attempt)
    release_job = next((j for j in jobs if j.get("name", "").startswith("Verify ")), None)
    sources: list[str] = ["run"]

    # The apply job's own record, if it handed one over.
    rec: dict = {}
    try:
        arts = api.get(f"repos/{repo}/actions/runs/{run_id}/artifacts?name=session-canister-journal-{attempt}")
        art = next((a for a in arts.get("artifacts", []) if not a.get("expired")), None)
        if art:
            rec = read_record(api.get_bytes(f"repos/{repo}/actions/artifacts/{art['id']}/zip"))
            sources.append("artifact")
    except ApiError as e:
        if not e.gone:
            # Not absent, unreadable just now: fail, so that the journal job
            # (or the next backfill) tries again, rather than post an entry
            # from lesser sources that would then count as journaled.
            raise
        warn(f"run {run_id} attempt {attempt}: no record artifact ({e.msg})")
    except (zipfile.BadZipFile, json.JSONDecodeError) as e:
        warn(f"run {run_id} attempt {attempt}: an unreadable record artifact ({e})")
    req = rec.get("request") or {}
    rows = rec.get("rows") or []

    def row(key: str) -> str | None:
        vals = [r[key] for r in rows if key in r]
        return vals[-1] if vals else None

    outcomes = [r["outcome"] for r in rows if "outcome" in r]

    # The log, when the record lacks what it would hold: no record at all,
    # or one that stops short (a cancellation after a line was logged but
    # before its row was recorded). The record's values win; the log fills
    # in what it lacks.
    log: dict = {"env": {}}
    # Each field is checked on its own: a record is complete only when it
    # ends the way a finished call or deploy ends, with what that ending
    # writes (the reply; a snapshot after an upgrade). Anything else, a
    # failure included (an EXIT trap's row can follow a snapshot logged but
    # not recorded), reads the log too.
    last = outcomes[-1] if outcomes else ""
    keys = {k for r in rows for k in r}
    if reached(job, "Admin call"):
        complete = outcome_class(last) in ("Ok", "Err") and {"reply", "canister", "installed_module"} <= keys
    elif reached(job, "Deploy"):
        # Every value the ending writes, and those written before it: a row
        # may be missing though a later one is there (a write that failed
        # is only a warning).
        base = {"canister", "module_before", "module_to_install", "get_status"}
        complete = (last == "upgraded and running" and base | {"snapshot_id", "module_after"} <= keys) or (
            last == "already installed; nothing upgraded" and base <= keys
        )
    else:
        complete = True
    if rec.get("rows_cut"):
        complete = False
    if job and (not req or (job.get("status") == "completed" and not complete)):
        try:
            log = parse_log(api.get_bytes(f"repos/{repo}/actions/jobs/{job['id']}/logs").decode("utf-8", "replace"))
            sources.append("log")
        except ApiError as e:
            if not e.gone:
                raise
            warn(f"run {run_id} attempt {attempt}: no log ({e.msg})")
    env = log["env"]

    title = run.get("display_title") or ""
    tm = re.match(r"^(staging|prod): (?:deploy (\S+)|(admin_\w+) (.*))$", title, re.S)
    target = req.get("target") or env.get("TARGET")
    if not target and job:
        target = job["name"].split(" on ", 1)[1]
    if not target and tm:
        target = tm.group(1)
    if not target:
        # A refused dispatch (method none, a malformed tag) matches no more
        # of the title than its target.
        target = run_target(run)
    if target not in TARGETS:
        target = None
    mode = req.get("mode") or env.get("MODE")
    if not mode and job:
        mode = job["name"].split(" on ", 1)[0]
    if not mode and tm:
        mode = "deploy" if tm.group(2) else "admin"
    if mode not in ("deploy", "admin"):
        mode = None
    tag = req.get("tag") or env.get("TAG")
    if not tag and release_job:
        tag = release_job["name"][len("Verify ") :]
    if not tag and tm and tm.group(2):
        tag = tm.group(2)

    actor = (att.get("triggering_actor") or {}).get("login") if att else None
    approvals = req.get("approvals")
    if approvals is None:
        try:
            approvals = [
                {"user": a["user"]["login"], "state": a["state"]}
                for a in api.get(f"repos/{repo}/actions/runs/{run_id}/approvals")
            ]
            approvals_note = "the run's, all attempts"
        except ApiError as e:
            if not e.gone:
                raise
            approvals, approvals_note = [], "unavailable"
        except (KeyError, TypeError):
            approvals, approvals_note = [], "unavailable"
    else:
        approvals_note = "at the request"

    entry: dict = {
        "schema": SCHEMA,
        "run_id": run_id,
        "run_attempt": attempt,
        "run_url": f"{run.get('html_url') or f'https://github.com/{repo}/actions/runs/{run_id}'}/attempts/{attempt}",
        "title": title,
        "head_branch": run.get("head_branch"),
        "head_sha": run.get("head_sha"),
        "target": target,
        "mode": mode,
        "tag": tag,
        "commit": req.get("commit") or env.get("COMMIT"),
        "module_sha256": req.get("module_sha256") or env.get("SHA256"),
        "canister_id": req.get("canister_id") or row("canister") or env.get("CANISTER_ID") or log.get("canister_id"),
        "requester": req.get("requester") or env.get("REQUESTER") or actor,
        "approvals": approvals,
        "approvals_from": approvals_note,
        "run_created_at": run.get("created_at"),
        "attempt_conclusion": (att or {}).get("conclusion"),
        "apply_job": None,
        "started_at": None,
        "reached_call": False,
        "sources": sources,
        "recorded_at": now,
    }
    if job:
        entry["apply_job"] = {
            "id": job["id"],
            "name": job["name"],
            "status": job.get("status"),
            "conclusion": job.get("conclusion"),
            "started_at": job.get("started_at"),
            "completed_at": job.get("completed_at"),
            "steps_reached": [s["name"] for s in job.get("steps") or [] if reached(job, s["name"])],
        }
        # When the call was made: the apply job's start, not the run's.
        entry["started_at"] = job.get("started_at")

    if mode == "admin":
        call = "Admin call"
        entry["reached_call"] = reached(job, call)
        method = req.get("method") or env.get("METHOD") or log.get("method") or (tm.group(3) if tm and tm.group(3) else None)
        if method not in ADMIN_METHODS:
            method = None
        if "argument" in req:
            argument, arg_src, complete = req["argument"], "artifact", True
        elif "argument" in log and (log.get("argument_whole") or not log.get("env_argument_whole")):
            argument, arg_src, complete = log["argument"], "log (Admin call)", log.get("argument_whole", False)
        elif "ARGUMENT" in env:
            # Whole only if a step's header shows it with nothing shaped like
            # an env key after it (see parse_log).
            argument, arg_src, complete = env["ARGUMENT"], "log (env)", bool(log.get("env_argument_whole"))
        elif tm and tm.group(4) is not None:
            argument, arg_src, complete = tm.group(4), "run title", False
        else:
            argument, arg_src, complete = None, None, False
        # From the log: the rows the summary had (the script marks a call
        # submitted before it sends it, then adds its outcome).
        submitted = "submitted; if no later outcome row follows, inspect"
        if not outcomes and log.get("called"):
            outcomes = [submitted] + ([log["outcome"]] if log.get("outcome") else [])
        elif outcomes and outcome_class(outcomes[-1]) == "submitted" and log.get("outcome"):
            # Recorded as submitted, and the log has the outcome that followed.
            outcomes = outcomes + [log["outcome"]]
            sources.append("log (outcome)")
        elif not outcomes and log.get("refused"):
            outcomes = ["refused before the call: " + log["refused"]]
        last = outcomes[-1] if outcomes else None
        entry["admin"] = {
            "method": method,
            "argument": argument,
            "argument_complete": complete,
            "argument_from": arg_src,
            "outcomes": outcomes,
            "outcome": last,
            "outcome_class": outcome_class(last),
            "reply": row("reply") if row("reply") is not None else log.get("reply"),
            "installed_module": row("installed_module") or log.get("installed_module"),
        }
        if row("why"):
            entry["admin"]["why"] = row("why")
    elif mode == "deploy":
        entry["reached_call"] = reached(job, "Deploy")
        if not outcomes and log.get("deploy_outcome"):
            outcomes = [log["deploy_outcome"]]

        entry["deploy"] = {
            "module_before": row("module_before") or log.get("module_before"),
            "module_to_install": row("module_to_install") or log.get("module_to_install"),
            "snapshot_id": row("snapshot_id") or log.get("snapshot_id"),
            "module_after": row("module_after") or log.get("module_after"),
            "outcomes": outcomes,
            "outcome": outcomes[-1] if outcomes else None,
            "get_status": row("get_status") or log.get("get_status"),
        }
    if log.get("error"):
        entry["error"] = log["error"]
    return entry


# ----------------------------------------------------------- the comments --


def fence_for(text: str, minimum: int = 3) -> str:
    """Longer than every run of backticks in the text, so nothing in it can
    close the block (as scripts/deploy-session-canister.sh's fence_for)."""
    longest = max([len(m) for m in re.findall(r"`+", text)] + [0])
    return "`" * max(minimum, longest + 1)


def cell(value) -> str:
    """A table cell: code, on one line, with nothing that ends the cell or the
    code span, and no @mention (it is in code)."""
    if value is None or value == "" or value == []:
        return "(none)"
    s = re.sub(r"\s+", " ", str(value)).replace("|", "\\|")
    f = "`" * (max([len(m) for m in re.findall(r"`+", s)] + [0]) + 1)
    pad = " " if s.startswith("`") or s.endswith("`") else ""
    return f"{f}{pad}{s}{pad}{f}"


def render(entry: dict, blocks: bool = True) -> str:
    t = entry.get("target") or "?"
    mode = entry.get("mode")
    a = entry.get("admin") or {}
    d = entry.get("deploy") or {}
    if mode == "admin":
        head = f"### {cell(a.get('method'))} on {t}: {a.get('outcome_class')}"
    elif mode == "deploy":
        head = f"### deploy {cell(entry.get('tag'))} on {t}: {cell(d.get('outcome'))}"
    else:
        head = f"### run {entry['run_id']} on {t}: no apply job"
    rows = [
        ("Run", f"{entry['run_url']} (run {entry['run_id']}, attempt {entry['run_attempt']}, ref {cell(entry.get('head_branch') or '?')})"),
        ("Apply job started (UTC)", cell(entry.get("started_at"))),
        ("Reached the call", "yes" if entry.get("reached_call") else "no"),
        ("Target", f"{cell(t)}, canister {cell(entry.get('canister_id'))}"),
        ("Release", f"{cell(entry.get('tag'))}, commit {cell(entry.get('commit'))}, module {cell(entry.get('module_sha256'))}"),
        ("Requested by", cell(entry.get("requester"))),
        (
            "Approved by",
            (", ".join(f"{cell(x.get('user'))} ({cell(x.get('state'))})" for x in entry.get("approvals") or []) or "(none recorded)")
            + f" ({entry.get('approvals_from')})",
        ),
    ]
    if mode == "admin":
        rows += [
            ("Method", cell(a.get("method"))),
            ("Outcome", cell(a.get("outcome"))),
            ("Outcome rows", " → ".join(cell(o) for o in a.get("outcomes") or []) or "(none)"),
            ("Installed module", cell(a.get("installed_module"))),
            ("Argument from", f"{a.get('argument_from') or '(none)'}{'' if a.get('argument_complete') else ', **may be cut short**'}"),
        ]
    elif mode == "deploy":
        rows += [
            ("Module before", cell(d.get("module_before"))),
            ("Snapshot taken", cell(d.get("snapshot_id"))),
            ("Module after", cell(d.get("module_after"))),
            ("Outcome", cell(d.get("outcome"))),
            ("get_status", cell(d.get("get_status"))),
        ]
    if entry.get("apply_job"):
        j = entry["apply_job"]
        rows.append(("Apply job", f"{cell(j['name'])}: {j.get('status')}, {j.get('conclusion') or 'no conclusion'}"))
    rows.append(("Sources", ", ".join(entry.get("sources") or [])))
    out = [head, "", "| | |", "|---|---|"]
    out += [f"| {k} | {v} |" for k, v in rows]
    out.append("")
    if mode == "admin":
        texts = [(label, text) for label, text in (("Argument", a.get("argument")), ("Reply", a.get("reply")), ("Why", a.get("why"))) if text is not None]
        if blocks:
            for label, text in texts:
                f = fence_for(text)
                out += [f"{label}:", "", f, text, f, ""]
        elif texts:
            out += [f"({', '.join(l for l, _ in texts)}: too long to show here beside the record; whole in the JSON block below.)", ""]
    return "\n".join(out)


def comment_body(entry: dict) -> str:
    js = json.dumps(entry, indent=1, sort_keys=True, ensure_ascii=False)
    jf = fence_for(js)
    marker = f"<!-- session-canister-journal run={entry['run_id']} attempt={entry['run_attempt']} -->"
    machine = f"<details><summary>Journal record (JSON)</summary>\n\n{jf}json\n{js}\n{jf}\n\n</details>\n"
    human = render(entry)
    body = f"{marker}\n{human}\n{machine}"
    if len(body) > MAX_COMMENT:
        # The JSON is the record: leave out the human-readable blocks whole
        # (a block cut part-way could leave a fence open over what follows).
        human = render(entry, blocks=False)
        body = f"{marker}\n{human}\n{machine}"
    for field in ("reply", "why"):
        if len(body) > MAX_COMMENT and (entry.get("admin") or {}).get(field):
            # Still too long: the reply and the refusal's reasons are in the
            # log and the summary, the argument only here. Keep the argument
            # (and the outcome) whole, and say what was left out.
            short = json.loads(json.dumps(entry))
            short["admin"][field] = None
            short["admin"][f"{field}_omitted"] = "too long for a comment beside the argument; see the run's log"
            return comment_body(short)
    if len(body) > MAX_COMMENT:
        die(f"run {entry['run_id']} attempt {entry['run_attempt']}: the record does not fit in a comment")
    check_no_secrets(body)
    return body


def check_no_secrets(body: str) -> None:
    for var in ("GH_TOKEN", "GITHUB_TOKEN"):
        v = os.environ.get(var)
        if v and len(v) >= 8 and v in body:
            die(f"refusing to post: the body holds ${var}")
    if re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", body):
        die("refusing to post: the body holds something shaped like a private key")


def parse_comment(c: dict) -> dict | None:
    """The JSON record of a journal comment, checked against its marker."""
    body = c.get("body") or ""
    m = MARKER_RE.match(body)
    if not m:
        return None
    # The JSON block is the last part of the body: its fence is longer than
    # any run of backticks inside it, so the first line that is that fence
    # alone ends it.
    jm = None
    for jm in re.finditer(r"^(`{3,})json\n(.*?)\n\1$\n*</details>\n*\Z", body, re.S | re.M):
        pass
    if not jm:
        warn(f"comment {c.get('html_url')}: a journal marker but no JSON block")
        return None
    try:
        entry = json.loads(jm.group(2))
    except json.JSONDecodeError:
        warn(f"comment {c.get('html_url')}: its JSON block does not parse")
        return None
    if str(entry.get("run_id")) != m.group(1) or str(entry.get("run_attempt")) != m.group(2):
        warn(f"comment {c.get('html_url')}: its JSON names another run than its marker")
        return None
    entry["_comment"] = {
        "url": c.get("html_url"),
        "author": (c.get("user") or {}).get("login"),
        "edited": c.get("updated_at") != c.get("created_at"),
        "created_at": c.get("created_at"),
    }
    return entry


# -------------------------------------------------------------- the issues --


def issue_title(target: str) -> str:
    return f"session-canister admin journal ({target})"


def find_issues(api, repo: str, target: str) -> list[dict]:
    issues = get_pages(api, f"repos/{repo}/issues?labels={LABEL},target:{target}&state=all")
    return sorted((i for i in issues if "pull_request" not in i), key=lambda i: i["number"])


def ensure_labels(api, repo: str, target: str) -> None:
    for name, color, desc in (
        (LABEL, "5319e7", "The session canister's admin journal (deploy-session-canister.yml)"),
        (f"target:{target}", "c5def5", f"Session canister target: {target}"),
    ):
        try:
            api.send("POST", f"repos/{repo}/labels", {"name": name, "color": color, "description": desc})
        except ApiError as e:
            if "already_exists" not in e.msg and "422" not in e.msg:
                raise


def journal_issue(api, repo: str, target: str, create: bool) -> dict | None:
    """The target's journal issue: the lowest-numbered issue with both
    labels. Created when there is none. Two writers that both create one (a
    journal job and a backfill, say) settle on the lowest number again; the
    one that created a higher one closes it as a duplicate, before it holds
    any entry."""
    issues = find_issues(api, repo, target)
    if issues or not create:
        if len(issues) > 1:
            warn(f"{len(issues)} journal issues for {target}; using #{issues[0]['number']}, the oldest")
        return issues[0] if issues else None
    ensure_labels(api, repo, target)
    body = (
        f"The durable copy of the session canister's admin journal for **{target}**: one comment per "
        f"attempt of `.github/workflows/{WORKFLOW}` on this target, written by its journal job "
        f"(`scripts/session-canister-journal.py`). Runbook: `docs/shared-sessions-operations.md`, 2.3 "
        f"and 8.10.\n\nDo not edit or delete the comments, and keep this issue pinned and open; "
        f"comment here only through that script.\n"
    )
    created = api.send(
        "POST",
        f"repos/{repo}/issues",
        {"title": issue_title(target), "body": body, "labels": [LABEL, f"target:{target}"]},
    )
    if created is None:  # dry run
        return {"number": 0, "html_url": "(dry run: a new issue)", "dry": True}
    issues = find_issues(api, repo, target)
    if issues and issues[0]["number"] != created["number"]:
        api.send(
            "PATCH",
            f"repos/{repo}/issues/{created['number']}",
            {"state": "closed", "state_reason": "not_planned"},
        )
        warn(f"another writer created #{issues[0]['number']} first; closed #{created['number']}")
        return issues[0]
    print(f"created the {target} journal issue: {created.get('html_url')} (pin it by hand)")
    return created


# Who may write journal entries: the journal job and the backfill job, both
# as the workflow token's bot. A comment by anyone else, marker or not, is
# not an entry: it neither counts as journaled nor feeds a replay, so that
# a commenter cannot hide an attempt or forge one. (Anyone who can write to
# the repository can still post as the bot from a workflow of their own; the
# journal is as trustworthy as write access, like the run history itself.)
TRUSTED_AUTHORS = {"github-actions[bot]"}


def journal_entries(api, repo: str, issue: dict | None) -> list[dict]:
    """The issue's entries: valid records, by a trusted author. Others are
    named, once each, and left out."""
    if not issue or issue.get("dry"):
        return []
    out = []
    for c in get_pages(api, f"repos/{repo}/issues/{issue['number']}/comments"):
        if not MARKER_RE.match(c.get("body") or ""):
            continue
        author = (c.get("user") or {}).get("login")
        if author not in TRUSTED_AUTHORS:
            warn(f"comment {c.get('html_url')} by {author} carries a journal marker; ignored (not a trusted author)")
            continue
        e = parse_comment(c)
        if e:
            out.append(e)
    return out


def journaled_keys(api, repo: str, issue: dict | None) -> set[tuple[int, int]]:
    return {(e["run_id"], e["run_attempt"]) for e in journal_entries(api, repo, issue)}


# ------------------------------------------------------------- the commands --


def list_runs(api, repo: str) -> list[dict]:
    path = f"repos/{repo}/actions/workflows/{WORKFLOW}/runs"
    # A run dispatched while the pages are read shifts them: a run can be
    # read twice, or missed. The list counts only if it holds as many runs
    # as the workflow reports; else it is read again, a few times, and then
    # the command fails rather than vouch for an incomplete journal.
    for tries_left in (2, 1, 0):
        runs = list({r["id"]: r for r in get_pages(api, path, "workflow_runs")}.values())
        total = api.get(f"{path}?per_page=1").get("total_count")
        if total is None or total == len(runs):
            return runs
        if tries_left:
            warn(f"listed {len(runs)} runs, but the workflow reports {total}; reading the list again")
            time.sleep(5 if isinstance(api, GhApi) else 0)
    die(f"listed {len(runs)} runs, but the workflow reports {total}: the run list is incomplete; try again")
    raise AssertionError("unreachable")


def run_target(run: dict) -> str | None:
    m = re.match(r"^(staging|prod): ", run.get("display_title") or "")
    return m.group(1) if m else None


def load_journal(api, repo: str, target: str, issues: dict) -> tuple[dict | None, set]:
    """The target's journal issue (None if there is none yet) and the
    attempts it holds, read once per command."""
    if target not in issues:
        issue = journal_issue(api, repo, target, create=False)
        issues[target] = (issue, journaled_keys(api, repo, issue))
    return issues[target]


def finished_attempts(run: dict) -> int:
    """How many of the run's attempts have ended: all, or all but the
    latest while it is re-run (the run's status is then that attempt's)."""
    n = run.get("run_attempt") or 1
    return n if run.get("status") == "completed" else n - 1


def record_run(api, repo: str, run: dict, upto: int | None, now: str, issues: dict, post: bool = True,
               backfill: bool = False) -> list[dict]:
    """Journals the attempts 1..upto of the run that have no entry yet. An
    attempt the journal already holds is skipped before anything about it
    is read, when the run's title names its target."""
    last = upto or run.get("run_attempt") or 1
    posted = []
    for attempt in range(1, last + 1):
        t = run_target(run)
        if post and t and (run["id"], attempt) in load_journal(api, repo, t, issues)[1]:
            print(f"run {run['id']} attempt {attempt}: already in the {t} journal")
            continue
        if backfill:
            # The attempt's own journal job may be posting now: leave it that
            # attempt (no shared concurrency group, whose pending-job eviction
            # would cancel journal jobs).
            jobs = get_pages(api, f"repos/{repo}/actions/runs/{run['id']}/attempts/{attempt}/jobs", "jobs")
            if any(j.get("name") == "Journal" and j.get("status") != "completed" for j in jobs):
                print(f"run {run['id']} attempt {attempt}: its journal job is still {next(j['status'] for j in jobs if j.get('name') == 'Journal')}; left to it")
                continue
        entry = build_entry(api, repo, run, attempt, now)
        target = entry["target"]
        if not target:
            warn(f"run {run['id']} attempt {attempt}: cannot tell its target; not journaled")
            continue
        if not post:
            posted.append(entry)
            continue
        # Built (and checked for secrets) before anything is written.
        body = comment_body(entry)
        issue, keys = load_journal(api, repo, target, issues)
        if issue is None:
            issue = journal_issue(api, repo, target, create=True)
            issues[target] = (issue, keys)
        elif backfill:
            # Read again just before posting: a journal job may have posted
            # since the backfill began. (Should both post, readers keep the
            # first entry of an attempt.)
            keys = journaled_keys(api, repo, issue)
            issues[target] = (issue, keys)
        if (run["id"], attempt) in keys:
            print(f"run {run['id']} attempt {attempt}: already in the {target} journal")
            continue
        api.send("POST", f"repos/{repo}/issues/{issue['number']}/comments", {"body": body})
        keys.add((run["id"], attempt))
        print(f"run {run['id']} attempt {attempt}: journaled on the {target} journal ({issue.get('html_url')})")
        posted.append(entry)
    return posted


def require_bot(args) -> None:
    """Entries count only when the workflow token's bot posts them (see
    TRUSTED_AUTHORS): posting from anywhere else would add comments that
    the journal then ignores."""
    if not args.dry_run and not args.fixtures and os.environ.get("GITHUB_ACTIONS") != "true":
        die(
            "entries count only when the workflow posts them: dispatch "
            "session-canister-journal-check.yml with backfill=true (preview with --dry-run)"
        )


def cmd_record(api, args, now) -> int:
    require_bot(args)
    run = api.get(f"repos/{args.repo}/actions/runs/{args.run}")
    if not (run.get("path") or "").endswith(WORKFLOW):
        die(f"run {args.run} is not a run of {WORKFLOW}")
    record_run(api, args.repo, run, args.attempt, now, {})
    return 0


def cmd_show(api, args, now) -> int:
    run = api.get(f"repos/{args.repo}/actions/runs/{args.run}")
    entries = record_run(api, args.repo, run, args.attempt, now, {}, post=False)
    for e in entries:
        if args.json:
            print(json.dumps(e, indent=1, sort_keys=True))
        else:
            print(comment_body(e))
    return 0


def cmd_backfill(api, args, now) -> int:
    require_bot(args)
    issues: dict = {}
    failed = []
    for run in sorted(list_runs(api, args.repo), key=lambda r: r["id"]):
        if args.target and run_target(run) not in (args.target, None):
            continue
        done = finished_attempts(run)
        if done < 1:
            print(f"run {run['id']}: still {run.get('status')}; left for its journal job")
            continue
        try:
            record_run(api, args.repo, run, done, now, issues, backfill=True)
        except ApiError as e:
            # Left for the next backfill; the other runs go on.
            warn(f"run {run['id']}: {e}; not journaled, try again later")
            failed.append(run["id"])
    if failed:
        print(f"{len(failed)} runs could not be read whole just now: {', '.join(map(str, failed))}", file=sys.stderr)
        return 1
    return 0


def cmd_report(api, args, now) -> int:
    targets = [args.target] if args.target else list(TARGETS)
    keys: set = set()
    for t in targets:
        keys |= journaled_keys(api, args.repo, journal_issue(api, args.repo, t, create=False))
    missing_applied, missing_other = [], []
    for run in sorted(list_runs(api, args.repo), key=lambda r: r["id"]):
        t = run_target(run)
        if t and t not in targets:
            continue
        for attempt in range(1, finished_attempts(run) + 1):
            if (run["id"], attempt) in keys:
                continue
            jobs = get_pages(api, f"repos/{args.repo}/actions/runs/{run['id']}/attempts/{attempt}/jobs", "jobs")
            job = apply_job_of(jobs, attempt)
            line = f"{run['id']}\t{attempt}\t{t or '?'}\t{one_line(run.get('display_title'))}\t{run.get('html_url')}/attempts/{attempt}"
            if job and job.get("started_at") and job.get("conclusion") != "skipped":
                missing_applied.append(line + f"\tapply job {job.get('conclusion') or job.get('status')}")
            else:
                missing_other.append(line + "\tno apply job ran")
    for line in missing_applied:
        print("MISSING\t" + line)
    for line in missing_other:
        print("missing (changed nothing)\t" + line)
    print(f"{len(missing_applied)} attempts whose apply job started have no journal entry; "
          f"{len(missing_other)} without an apply job have none")
    if missing_applied or (args.strict and missing_other):
        print("backfill them: dispatch session-canister-journal-check.yml with backfill=true", file=sys.stderr)
        return 1
    return 0


def one_line(s: str | None) -> str:
    """A run title as one line of plain text, for output a workflow prints
    or puts in its summary: no line breaks or other control characters
    (a line of its own could read as a workflow command)."""
    return re.sub(r"[\x00-\x1f\x7f\u0085\u2028\u2029]", " ", s or "")


def parse_time(s: str) -> dt.datetime:
    s = s.strip()
    if re.fullmatch(r"\d+", s):
        v = int(s)
        if v > 10**15:  # nanoseconds, as the IC reports times
            return dt.datetime.fromtimestamp(v // 10**9, dt.timezone.utc) + dt.timedelta(microseconds=v % 10**9 // 1000)
        return dt.datetime.fromtimestamp(v, dt.timezone.utc)
    s = s.replace(" UTC", "Z")
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    t = dt.datetime.fromisoformat(s)
    if t.tzinfo is None:
        die(f"{s}: give a time zone (Z for UTC)")
    return t.astimezone(dt.timezone.utc)


def _candid():
    """scripts/check-admin-argument.py, which parses Candid values the way the
    apply job checks them: quoted and hashed labels, comments, annotations."""
    import importlib.util

    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "check-admin-argument.py")
    spec = importlib.util.spec_from_file_location("check_admin_argument", path)
    mod = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    spec.loader.exec_module(mod)
    return mod


CANDID = _candid()


def _unwrap(v):
    while v and v[0] == "annotated":
        v = v[1]
    return v


def _is(label, name: str) -> bool:
    """A Candid label that names `name`: written out, quoted, or hashed."""
    return label == name or label == CANDID.idl_hash(name)


def candid_fields(arg: str | None) -> dict | None:
    """The fields of the argument's one record, label -> value (as
    check-admin-argument.py parses them), or None when it cannot be read."""
    if not arg:
        return None
    try:
        values = CANDID.parse_args(arg)
    except Exception:  # its ParseError, or anything a malformed text raises
        return None
    if len(values) != 1:
        return None
    v = _unwrap(values[0])
    if not v or v[0] != "record":
        return None
    return {label: _unwrap(value) for label, value in v[1]}


def _field(fields: dict, name: str):
    for label, value in fields.items():
        if _is(label, name):
            return value
    return None


def is_revocation_purge(arg: str | None) -> bool | None:
    """Whether a purge filter selects by `opened_by` or `kid` (`variant { Is
    = … }`, however spelled): a revocation (8.6, 4.6). None when the argument
    cannot be read."""
    fields = candid_fields(arg)
    if fields is None:
        return None
    for name in ("opened_by", "kid"):
        v = _field(fields, name)
        if v and v[0] == "variant" and _is(v[1], "Is"):
            return True
    return False


def config_parts(arg: str | None) -> tuple[bool, bool] | None:
    """(sets the allow-list, sets anything else) for an admin_update_config
    patch: a field with an `opt` value sets it, one that is `null` (or left
    out) does not. None when the argument cannot be read."""
    fields = candid_fields(arg)
    if fields is None:
        return None
    allow = rest = False
    for label, value in fields.items():
        if not value or value[0] == "null":
            continue
        if _is(label, "authorized"):
            allow = True
        else:
            rest = True
    return allow, rest


def classify(e: dict) -> tuple[str, str]:
    """replay / inspect / skip for an admin entry, as runbook 8.10 step 2."""
    a = e.get("admin") or {}
    cls = a.get("outcome_class")
    if cls == "refused before the call":
        return "skip", "refused before the call; changed nothing"
    if cls == "Err":
        return "skip", "the canister refused the call (Err); changed nothing"
    if not e.get("reached_call"):
        return "skip", "stopped before its Admin call step; changed nothing"
    if a.get("method") == "admin_update_config" and a.get("argument_complete") and config_parts(a.get("argument")) == (False, False):
        return "skip", "admin_update_config(record {}) changes nothing (8.10 step 4); skip it if it is this procedure's"
    if cls == "Ok":
        return "replay", "Ok"
    if cls in ("call failed", "unrecognized reply"):
        return "inspect", cls
    return "inspect", "reached its Admin call step with no final outcome (submitted or none): compare with get_status / get_key_checks"


UNCERTAIN = "uncertain: its argument cannot be read whole, check it by hand"


def group(e: dict) -> list[str]:
    """Where an entry goes in 8.10: step 5 (key checks, retirements,
    revocation purges), step 3 (the allow-list) or step 8 (the rest). An
    argument that cannot be read whole, or parsed, is marked uncertain and
    put where it might belong, never left out."""
    a = e.get("admin") or {}
    m = a.get("method")
    arg = a.get("argument") if a.get("argument_complete") else None
    if m in ("admin_set_key_check", "admin_retire_kid"):
        return ["key (step 5)"]
    if m == "admin_purge_sessions":
        rev = is_revocation_purge(arg)
        if rev is None:
            return ["key (step 5): revocation purge?", "rest (step 8): purge?", UNCERTAIN]
        return ["key (step 5): revocation purge"] if rev else ["rest (step 8): purge, bound created_to to T_snap"]
    if m == "admin_update_config":
        parts = config_parts(arg)
        if parts is None:
            return ["allow-list (step 3)?", "rest (step 8)?", UNCERTAIN]
        allow, rest = parts
        g = []
        if allow:
            g.append("allow-list (step 3)")
        if rest:
            g.append("rest (step 8)" + (", without authorized" if allow else ""))
        return g or ["rest (step 8): sets nothing"]
    return ["?", UNCERTAIN]


def cmd_replay(api, args, now) -> int:
    t_snap = parse_time(args.since)
    issue = journal_issue(api, args.repo, args.target, create=False)
    if not issue:
        die(f"no journal issue for {args.target} (labels {LABEL}, target:{args.target})")
    all_entries = journal_entries(api, args.repo, issue)
    entries = [e for e in all_entries if e.get("target") == args.target]
    # One entry per attempt: the first comment for it.
    seen, uniq = set(), []
    for e in entries:
        k = (e["run_id"], e["run_attempt"])
        if k not in seen:
            seen.add(k)
            uniq.append(e)
    admin = [e for e in uniq if e.get("mode") == "admin"]

    def started(e):
        s = e.get("started_at")
        return parse_time(s) if s else None

    # GitHub gives a job's start to the second: an entry within a second of
    # T_snap may have started after it, and is kept, flagged.
    near = dt.timedelta(seconds=1)
    since = sorted((e for e in admin if started(e) and started(e) > t_snap - near), key=started)
    picked = []
    for e in since:
        verdict, why = classify(e)
        notes = []
        if abs(started(e) - t_snap) < near:
            notes.append("started within a second of T_snap (GitHub gives seconds only): it may be before or after the snapshot; check it")
        if not (e.get("admin") or {}).get("argument_complete"):
            notes.append("the argument may be cut short: read it from the run, or the hand notes")
        if e["_comment"]["edited"]:
            notes.append("the comment was edited after it was posted")
        if UNCERTAIN in (group(e) if verdict != "skip" else []):
            notes.append(UNCERTAIN)
        picked.append({"entry": e, "verdict": verdict, "why": why, "groups": group(e) if verdict != "skip" else [], "notes": notes})

    # A purge that may still have been running at T_snap: the last Ok purge
    # before it, and every later one before it that may have been submitted.
    # Surely before T_snap: an entry within its second is in `since`
    # (flagged) instead, and cannot clear the purges before it.
    before = sorted((e for e in admin if started(e) and started(e) <= t_snap - near and (e.get("admin") or {}).get("method") == "admin_purge_sessions"), key=started)
    running = []
    for e in before:
        cls = (e.get("admin") or {}).get("outcome_class")
        if cls == "Ok" and not e["_comment"]["edited"]:
            running = [e]
        elif e["_comment"]["edited"] or (e.get("reached_call") and cls in ("submitted", "none", "call failed", "unrecognized reply")):
            # An edited entry says what it says now: kept, for a look.
            running.append(e)
    # Revocations only, but an argument that cannot be read whole, or an
    # edited entry, might be one: kept, and flagged.
    running = [
        e
        for e in running
        if e["_comment"]["edited"]
        or is_revocation_purge((e.get("admin") or {}).get("argument") if (e.get("admin") or {}).get("argument_complete") else None)
        is not False
    ]

    # An edited entry can have been edited out of the lists above (its mode,
    # target, method or start changed): every edited entry not listed is
    # named. Its comment's own creation time, which no edit changes, says
    # whether it may belong after T_snap; if so, the replay is not done.
    listed = {id(p["entry"]) for p in picked} | {id(e) for e in running}
    edited_other = [e for e in all_entries if e["_comment"]["edited"] and id(e) not in listed]
    edited_after = [
        e for e in edited_other
        if not e["_comment"].get("created_at") or parse_time(e["_comment"]["created_at"]) > t_snap - near
    ]

    def edited_info(e):
        return {"run_id": e["run_id"], "run_attempt": e["run_attempt"], "comment": e["_comment"]["url"],
                "comment_created_at": e["_comment"].get("created_at"), "after_t_snap": e in edited_after}

    # The allow-list comes from the latest entry that set it and answered
    # Ok; an entry after it that may have set it too (inspect, or an
    # argument that could not be read) is pending until someone looks.
    allow = [p for p in picked if p["verdict"] == "replay" and "allow-list (step 3)" in p["groups"]]
    after = picked.index(allow[-1]) if allow else -1
    allow_pending = [
        p for p in picked[after + 1:]
        if p["verdict"] != "skip" and ({"allow-list (step 3)", "allow-list (step 3)?"} & set(p["groups"]))
    ]

    def purge_info(e):
        a = e.get("admin") or {}
        return {
            "run_id": e["run_id"],
            "run_attempt": e["run_attempt"],
            "started_at": e.get("started_at"),
            "outcome_class": a.get("outcome_class"),
            "argument": a.get("argument"),
            "argument_complete": bool(a.get("argument_complete")),
            "revocation": {True: "yes", False: "no"}.get(is_revocation_purge(a.get("argument")) if a.get("argument_complete") else None, "unknown"),
            "comment": (e.get("_comment") or {}).get("url"),
            "edited": bool((e.get("_comment") or {}).get("edited")),
        }
    # Runs since T_snap with no entry: the journal may be incomplete.
    # And purges before T_snap with no entry, made since the last purge the
    # journal shows answered Ok before it: one of them may have been a
    # revocation still running at T_snap.
    gaps = []
    if not args.no_check:
        keys = {(e["run_id"], e["run_attempt"]) for e in uniq}
        last_ok = max(
            (started(e) for e in before if (e.get("admin") or {}).get("outcome_class") == "Ok" and not e["_comment"]["edited"]),
            default=None,
        )
        for run in list_runs(api, args.repo):
            if run_target(run) != args.target or not run.get("updated_at"):
                continue
            if run.get("status") != "completed":
                gaps.append(f"run {run['id']}: still {run.get('status')} ({run.get('html_url')}): let it end first (8.10)")
                continue
            if parse_time(run["updated_at"]) <= t_snap - near:
                is_purge = (run.get("display_title") or "").startswith(f"{args.target}: admin_purge_sessions")
                if not is_purge or (last_ok and parse_time(run["updated_at"]) < last_ok):
                    continue
            for attempt in range(1, (run.get("run_attempt") or 1) + 1):
                if (run["id"], attempt) not in keys:
                    gaps.append(f"run {run['id']} attempt {attempt}: {one_line(run.get('display_title'))} ({run.get('html_url')}/attempts/{attempt})")

    if args.json:
        print(json.dumps({
            "target": args.target,
            "t_snap": t_snap.isoformat(),
            "entries": [
                {
                    "verdict": p["verdict"],
                    "why": p["why"],
                    "groups": p["groups"],
                    "notes": p["notes"],
                    "run_id": p["entry"]["run_id"],
                    "run_attempt": p["entry"]["run_attempt"],
                    "started_at": p["entry"]["started_at"],
                    "method": p["entry"]["admin"]["method"],
                    "argument": p["entry"]["admin"]["argument"],
                    "outcome": p["entry"]["admin"]["outcome"],
                    "comment": p["entry"]["_comment"]["url"],
                }
                for p in picked
            ],
            "allow_list_from": allow[-1]["entry"]["run_id"] if allow else None,
            "allow_list_pending": [
                {"run_id": p["entry"]["run_id"], "run_attempt": p["entry"]["run_attempt"], "verdict": p["verdict"], "comment": p["entry"]["_comment"]["url"]}
                for p in allow_pending
            ],
            "purges_maybe_running_at_t_snap": [purge_info(e) for e in running],
            "missing_entries": gaps,
            "edited_not_listed": [edited_info(e) for e in edited_other],
        }, indent=1))
        return 1 if gaps or edited_after else 0

    print(f"Admin journal of {args.target} since T_snap {t_snap.isoformat()} (runbook 8.10 step 2), "
          f"oldest first, by the apply job's start; from {issue.get('html_url')}")
    print()
    for i, p in enumerate(picked, 1):
        e, a = p["entry"], p["entry"]["admin"]
        print(f"{i}. {p['verdict'].upper():8} {e['started_at']}  {a['method']}  run {e['run_id']} attempt {e['run_attempt']}")
        print(f"   why: {p['why']}")
        if p["groups"]:
            print(f"   goes to: {'; '.join(p['groups'])}")
        print(f"   outcome: {a.get('outcome') or '(none)'}")
        print("   argument:")
        for line in (a.get("argument") or "(unknown)").split("\n"):
            print(f"     {line}")
        for n in p["notes"]:
            print(f"   NOTE: {n}")
        print(f"   {e['_comment']['url']}")
    if not picked:
        print("(no admin entry since T_snap)")
    print()

    def listing(title, pred):
        sel = [p for p in picked if p["verdict"] != "skip" and pred(p)]
        print(f"{title}: " + (", ".join(f"#{picked.index(p) + 1} ({p['verdict']})" for p in sel) or "none"))

    listing("Step 5, key checks, retirements and revocation purges, oldest first", lambda p: any(g.startswith("key") for g in p["groups"]))
    if allow:
        print(f"Step 3, the allow-list: #{picked.index(allow[-1]) + 1}'s `authorized` (the latest entry that set it and answered Ok)")
    else:
        print("Step 3, the allow-list: no entry since T_snap set it and answered Ok; use the current list")
    for p in allow_pending:
        print(f"  PENDING #{picked.index(p) + 1} ({p['verdict']}) may have set it later: inspect it before you choose ({p['entry']['_comment']['url']})")
    listing("Step 8, the rest, oldest first", lambda p: any(g.startswith("rest") for g in p["groups"]))
    if running:
        print()
        print("Revocation purges that may have been running at T_snap (count them for step 3, unless you saw them done before it):")
        for e in map(purge_info, running):
            print(f"  run {e['run_id']} attempt {e['run_attempt']} ({e['started_at']}, {e['outcome_class']}, revocation: {e['revocation']}): {e['argument'] or '(unknown)'}")
            if not e["argument_complete"]:
                print(f"    the journal holds only part of its argument: {UNCERTAIN}")
            if e["edited"]:
                print("    its comment was edited after it was posted: check it against the run")
            print(f"    {e['comment']}")
    print()
    print("Add any admin call made by hand since T_snap (the incident notes).")
    if edited_other:
        print()
        print("Edited entries not listed above (an edit may have moved them out; read each against its run):")
        for e in map(edited_info, edited_other):
            when = "posted after T_snap: it may belong in the list" if e["after_t_snap"] else "posted before T_snap"
            print(f"  run {e['run_id']} attempt {e['run_attempt']}, {when}: {e['comment']}")
    if gaps or edited_after:
        print()
        if gaps:
            print("WARNING: runs of this target since T_snap with no journal entry (backfill, then run this again):")
            for g in gaps:
                print(f"  {g}")
        if edited_after:
            print("WARNING: edited entries posted after T_snap are not in the list: settle them by hand (above)")
        return 1
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter)
    # The common options go before or after the command alike: each
    # subcommand takes them too, and leaves the value given before it alone
    # unless given again (SUPPRESS).
    def common(p, top):
        d = (lambda v: v) if top else (lambda v: argparse.SUPPRESS)
        p.add_argument("--repo", default=d(os.environ.get("GITHUB_REPOSITORY") or "dfinity/imcp2"))
        p.add_argument("--dry-run", action="store_true", default=d(False))
        p.add_argument("--fixtures", default=d(None))

    common(ap, True)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add(name):
        p = sub.add_parser(name)
        common(p, False)
        return p

    for name in ("record", "show"):
        p = add(name)
        p.add_argument("--run", type=int, required=True)
        p.add_argument("--attempt", type=int)
        p.add_argument("--json", action="store_true")
    p = add("backfill")
    p.add_argument("--target", choices=TARGETS)
    p = add("report")
    p.add_argument("--target", choices=TARGETS)
    p.add_argument("--strict", action="store_true")
    p = add("replay")
    p.add_argument("--target", choices=TARGETS, required=True)
    p.add_argument("--since", required=True, help="T_snap: ISO 8601 with a zone, or Unix seconds (or nanoseconds)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--no-check", action="store_true", help="do not look for runs with no entry")
    args = ap.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repo):
        die(f"--repo {args.repo!r} is not OWNER/NAME")
    api = FixtureApi(args.fixtures, args.dry_run) if args.fixtures else GhApi(args.dry_run)
    now = os.environ.get("JOURNAL_NOW") or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"record": cmd_record, "show": cmd_show, "backfill": cmd_backfill, "report": cmd_report, "replay": cmd_replay}[args.cmd](api, args, now)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (Fail, ApiError) as e:
        print(f"session-canister-journal: {e}", file=sys.stderr)
        sys.exit(2)
