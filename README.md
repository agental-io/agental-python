# agental

Python SDK for [agental.io](https://agental.io): a Linux virtual machine of your own over HTTP. One call makes it, another runs a command in it, another stops it. Its disk is kept while it is stopped.

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install agental-sdk
```

Debian and Ubuntu refuse `pip install` outside a virtual environment, hence the `.venv`. If `python3 -m venv` says `ensurepip` is not available, run `sudo apt install python3-venv` first. On Windows, activate it with `.venv\Scripts\activate`. With [uv](https://docs.astral.sh/uv/), `uv venv` and `uv pip install agental-sdk` do the same.

Then `from agental import Agental`. Python 3.10 or later. It depends on `httpx` and nothing else.

## Start

Outside a sandbox, make an API key in the console and put it in `AGENTAL_API_KEY`. Inside a sandbox, use [SandboxSelf](#sandbox-capabilities). The SDK never selects an account key automatically there.

**Change in 2.0.** Either `AGENTAL_SANDBOX_ID` or `AGENTAL_SANDBOX_TOKEN` prevents automatic account sign-in, even in CI. Keep account operations on the external controller. Inside an Agental runner, use the job VM's run identity. If the identity is incomplete or expired, get a fresh run environment.

```python
from agental import Agental

agental = Agental()

sandbox = agental.sandboxes.create(size="small")  # tiny, small, medium, large or xlarge

result = sandbox.exec("uname -a")
print(result.exit_code, result.stdout)

sandbox.files.write("app/main.py", "print('hello')\n")
print(sandbox.exec(["python3", "/opt/agental/app/main.py"]).stdout)

sandbox.delete()
```

`create` answers when the machine is running. A sandbox you already have is `agental.sandboxes.get(id)`, and `agental.sandboxes.list()` gives all of them.

## asyncio

`AsyncAgental` is the same client, awaited.

```python
import asyncio
from agental import AsyncAgental

async def main() -> None:
    async with AsyncAgental() as agental:
        sandbox = await agental.sandboxes.create()
        print((await sandbox.exec("uname -a")).stdout)
        await sandbox.delete()

asyncio.run(main())
```

## Commands

```python
sandbox.exec(["ls", "-la", "/opt/agental"])  # the arguments exactly, no shell
sandbox.exec("cd /opt/agental && npm test")  # a line of shell, run by sh -c
```

- A command that fails is an answer, not an error: read `exit_code`.
- Every command starts fresh, as root in `/root`. A `cd` or an `export` does not carry over to the next one.
- A command gets 60 seconds unless you pass `timeout`, in seconds, up to 90. One that runs out is killed and exits `124`. For longer, use `commands.run` below, up to 600.
- Each of `stdout` and `stderr` is cut at 1 MB, and `truncated` is then true.

To see output as it arrives:

```python
for event in sandbox.exec_stream("npm test"):
    if event.type == "exit":
        print("exited", event.exit_code)
    else:
        print(event.data, end="")
```

For a command that takes more than a minute, do not hold a request open for it:

```python
build = sandbox.commands.run("cd /opt/agental && make", timeout=600)
print(build.status, build.exit_code, build.stdout)

# or start it and look later
started = sandbox.commands.start("make")
now = sandbox.commands.get(started.id)
```

A started command runs until it exits, its time limit runs out, or its sandbox stops, whether or not anyone is watching. `no_timeout=True` gives it no limit of its own:

```python
dev = sandbox.commands.start(["npm", "run", "dev"], no_timeout=True, cwd="/opt/agental/app", env={"PORT": "3000"}, stdin=True)

# its output, as bytes, from any offset: it goes on by itself after a cut
for event in sandbox.commands.output(dev.id):
    if event.type == "output":
        print(event.data.decode(errors="replace"), end="")
    elif event.type == "gap":
        print(f"[{event.to - event.offset} bytes of {event.stream} were overwritten]")
    else:
        print("ended", event.command.end_reason)

stdin = sandbox.commands.stdin(dev.id)
stdin.write("rs\n")
stdin.close()

sandbox.commands.kill(dev.id, grace=10)  # TERM, then KILL after 10 seconds
sandbox.commands.delete(dev.id)
```

- Each stream keeps its last 1 MiB while its sandbox runs: older bytes come as a `gap`, never silently missing. A command's `stdout` and `stderr` keep its last 65,536 characters after that.
- `env` values are never written to agental's records or logs.
- `signal(id, "INT")` reaches every process of the command, those it left in the background too.

## Jobs

A job runs a command in a sandbox you keep, or in a fresh one made from a template for each run: every so often, on a cron, once, or only when asked.

```python
tick = agental.jobs.create(sandbox="scraper", command="python3 scrape.py", every="1h", name="scrape")
agental.jobs.create(sandbox="scraper", command="./digest.sh", cron="0 7 * * 1-5", time_zone="Europe/Sofia")

run = agental.jobs.run("scrape", wait=600)  # one run now, waited for: outcome, exit_code, stdout, stderr
runs = agental.jobs.runs("scrape")  # the latest first
output = agental.jobs.run_output("scrape", runs[0].id)  # one run with its output
agental.jobs.pause("scrape")  # and resume("scrape")
agental.jobs.list(sandbox="scraper")  # one sandbox's; list() for all of them
failed = agental.job_runs(outcome="failed", limit=20)  # every job's runs

# A fresh sandbox for each run, made from a template: deleted after a run that succeeds, kept stopped for 30 minutes after one that fails.
tests = agental.jobs.create(template="ci", size="medium", keep_failed_for="30m", command="npm test", every="1h", name="tests")
last = agental.jobs.runs("tests")[0]
if last.keep_until:
    agental.jobs.keep_sandbox("tests", last.id)  # its sandbox becomes an ordinary one of yours, deleted only by you
agental.jobs.list(template="ci")  # the jobs that make their sandboxes from one template

# Try a failed run twice more, and tell a webhook rather than mail when one fails for good.
agental.jobs.update("tests", retries=2, alerts="webhook")
for run in agental.jobs.runs("tests"):
    print(run.attempt, run.outcome, run.failed_for_good)  # 1, 2, 3: the tries of one due time

# Inputs: the variables a run is given, as its command's environment.
agental.jobs.create(
    sandbox="scraper",
    command='python3 report.py --day "$REPORT_DAY"',
    name="report",
    inputs={"REPORT_DAY": "yesterday", "API_TOKEN": {"default": "s3cret", "secret": True}},
)
report = agental.jobs.run("report", inputs={"REPORT_DAY": "2026-11-15"}, wait=120)
agental.jobs.run_again("report", report.id, wait=120)  # the same inputs, secret ones too

# Put a job by its name: made, or changed to exactly this, as agental job apply does.
put = agental.jobs.put("nightly", sandbox="scraper", command="npm test", cron="0 3 * * *")
print(put.created, put.changed, put.job.id)

# An HTTP address: a POST to it starts a run, from anywhere, with no API key.
made = agental.jobs.triggers.create("report")  # made.secret is shown this once
httpx.post(made.trigger.url, headers={"Authorization": f"Bearer {made.secret}"}, json={"REPORT_DAY": "2026-11-15"})
agental.jobs.triggers.create("report", signature="github")  # a GitHub webhook's: X-Hub-Signature-256
agental.jobs.triggers.update("report", made.trigger.id, respond="wait", rate_per_minute=10)
rotated = agental.jobs.triggers.rotate("report", made.trigger.id)  # the old secret no longer calls it
agental.jobs.calls("report")  # the calls refused in the last 7 days, with why
agental.jobs.triggers.delete("report", made.trigger.id)
```

- A job is named by its id or its name. `create()` and `update()` take the fields by name, or the API's JSON as `body`, with what is named going over it; in `body`, `"every": None` clears it.
- When a run finds the sandbox stopped, it starts it, runs, and stops it again when the command ends, keeping its disk: you pay for the minutes it runs. `after="pause"` pauses it again instead, keeping its memory too. `if_stopped="skip"` runs only while it runs.
- A sandbox someone started again, sent a command or moved the stop of meanwhile is left running.
- Every minute at the most: for anything more often, leave the sandbox running and loop inside it. `at` runs it once, at a date and time; with no `every`, `cron` or `at` it runs only when asked.
- With `at`, `after="delete"` deletes the sandbox once the run's command exits 0, whether the run started it or not; the run says so in `deleted_sandbox`. A run that fails, times out or does not run leaves it, so that it can be looked at. It takes a key that may delete the sandbox.
- `retries` (0 to 5, 0 unless it says) tries a run that failed or ran out of time again, after 30 seconds, then 2 minutes, 8, 32 and about 2 hours. Each try is a run of its own: `attempt` is 1 for the first, and the one with no tries left is `failed_for_good`. A run that could not get a sandbox is tried again every 30 seconds within its timeout, its tries left as they were. A pause drops a retry that waits.
- `alerts` says who is told when a run fails for good and when the job works again: `"email"`, the default, mails its maker and the organization's owners and admins once a stretch of failures, again when it works, and when it pauses itself; `"webhook"` sends the events `job.run_failed`, with the last 4 KB of its output, and `job.recovered`; `"both"`; or `"none"`. `failing_since` says when the stretch began, `None` while it works.
- After 10 runs one after another fail for good, a job pauses itself and says why in `paused_reason`; resuming it clears that.
- While a run still goes, the next is skipped. `overlap="replace"` stops it instead, `"parallel"` runs both.
- A run gets 10 minutes unless `timeout` says, in seconds, up to six hours. One that could not be made on time is `missed`, and never made up later.
- `run(..., wait=SECONDS)` raises `AgentalTimeoutError` for a run still going after that long; the run goes on. The API holds the call until the run ends, up to 90 seconds of it, and the run is read after that.
- `inputs` are a job's variables, by name (upper-case letters, digits and underscores): a default, `None` for one a run must be given (only on a job that runs when asked), or `{"default": ..., "secret": True}` for one sealed where it is kept and shown as `••••`, in output too. A run by the clock is given the defaults; `run(job, inputs={...})` gives values over them, and a run says what it was given in `inputs`. One the job does not name is refused with `unknown_input`, and one it needs and was not given with `input_required`. `run_again(job, run_id)` runs it again with what that run was given.
- `put(name, ...)` makes the job of that name, or changes it to exactly what it is given, whatever is left out going back to its default, and answers a `JobPut`: the job, `created`, and `changed`, False where it was that already. `agental.jobs.usage()` counts this month's runs and their running time by job.
- A trigger is a job's HTTP address, `url`. A caller sends its secret as `Authorization: Bearer`, or signs the body with it: `signature="github"` takes `X-Hub-Signature-256`, `"stripe"` takes `Stripe-Signature`, and `"hmac-sha256"` an HMAC-SHA256 of the body in `header` (`X-Signature` unless it says). The secret is shown once, when it is made or rotated. The fields of a JSON body that the job names in its inputs are given to the run, and the whole request is a file its command reads at `$AGENTAL_REQUEST`. A call is answered at once with the run's id (`respond="accepted"`), or held until the run ends, up to 60 seconds (`"wait"`). An `Idempotency-Key` header, or GitHub's delivery id, makes a delivery sent twice in 24 hours one run. It takes `rate_per_minute` calls a minute, 60 unless it says. A run a call starts has `started_by == "http"`. A call refused is listed by `jobs.calls(job)` for 7 days, with why.
- On fresh sandboxes (`template=`), each run's sandbox is made running and deleted after a run that succeeds. After one that fails it is kept, stopped, until the run's `keep_until` (`keep_failed_for`, 24 hours unless it says, `"0"` to `"7d"`), so that it can be looked at, then deleted; `keep_sandbox(job, run_id)` keeps it for good. `if_stopped` and `after` are for a sandbox you keep, and are `None` on a fresh job. A run whose sandbox someone stopped or deleted while it ran is `cancelled`.
- A template that jobs make their fresh sandboxes from is deleted only with `template.delete(pause_jobs=True)`, which pauses them; without it the delete is refused with `in_use_by_jobs`.

## Files

A path is relative to the work folder, `/opt/agental`, or absolute: anywhere on the machine, as root sees it. A file can be up to 10 MB.

```python
sandbox.files.write("notes.txt", "hi")
sandbox.files.read("notes.txt")  # "hi"
sandbox.files.write("logo.png", data)  # bytes
sandbox.files.read_bytes("logo.png")
sandbox.files.read("/etc/hostname")

file = sandbox.files.get("notes.txt")  # path, bytes, modified_at, text
sandbox.files.write("notes.txt", "ho", if_modified_at=file.modified_at)  # file_changed if it was changed since

sandbox.files.list("/var/log")  # path, entries (name, kind, bytes, modified_at), truncated
sandbox.files.make_folder("out/today")
sandbox.files.move("notes.txt", "out/today/notes.txt")  # file_exists if something is there
sandbox.files.delete("out", recursive=True)
```

## Stop, start, fork, snapshot

```python
sandbox.stop()   # the disk is kept, what was running is not: free for 14 days, then $0.05 a GB a month of what it stores
sandbox.pause()  # or keep its memory too, priced the same way: resume() puts back every process as it was
sandbox.resume()
sandbox.start()  # waits until it is running, also when it has to be brought back from storage

copy = sandbox.fork()  # a new sandbox with the same disk
live = sandbox.fork(memory=True)  # Firecracker only, when the source has no explicit capability policy

snapshot = sandbox.snapshot("before-upgrade")
sandbox.restore(snapshot.id)  # roll the disk back
fresh = agental.sandboxes.create(snapshot_id=snapshot.id)
```

A snapshot's `state` is `ready` when it can be used. `deleting` is one whose delete was asked and is finishing by itself, and `rolling_back` is one a roll-back of its sandbox to an earlier snapshot is discarding: it is `ready` again, usually within a minute, if the roll-back was not made. Rolling back to one that is not `ready`, or making a sandbox from it, raises an `ApiError` with the status 409 and the code `under_way`.

## Spot sandboxes

Half the list price, for work that is cheap to repeat: evals, batch jobs, test runs. A spot sandbox runs in room nobody else is paying for, and that room is taken back when a standard sandbox needs it.

```python
from agental import Spot

sandbox = agental.sandboxes.create("eval-run", spot=Spot(on_reclaim="delete", warn_at=0.3))  # Spot() takes the defaults, "stop" and 0.5
sandbox.spot  # on_reclaim, warn_at, reclaim_chance; None on a standard sandbox
sandbox.update(spot=Spot(on_reclaim="delete"))
sandbox.update(spot=None)  # a standard sandbox, at the list price from now
```

- `on_reclaim` is what is done when its room is taken back: `"stop"` keeps its disk, never its memory, and it starts again as spot; `"delete"` deletes it.
- `reclaim_chance`, 0 to 1, is its chance of being stopped in the next minute, worked out every minute while it runs. It is a hint, not a promise: a burst of starts can stop it within seconds. The event `sandbox.reclaim_chance` is sent when it crosses `warn_at`, up or down.
- It is not counted in the plan's running count. Its starts count toward the free starts, and past them pay a burst fee at the spot price, half a standard start's. A create raises `ApiError` with `spot_capacity_exceeded` when no server in the region has spare room now (try again later), and `spot_needs_top_up` before the account's first payment. It never keeps its memory: `pause()` raises `spot_keeps_no_memory`.

## Regions

A sandbox is made in one region and stays there. `eu` has servers in the European Economic Area or the United Kingdom; `us` and `apac` are the others, where they have servers.

```python
from agental import ApiError

for region in agental.regions():  # the regions you can make sandboxes in now, the default first
    print(region.name, region.label, region.default, region.sizes_with_room)

sandbox = agental.sandboxes.create(region="eu")
sandbox = agental.sandboxes.create(region=["eu", "us"])  # the first of them that has room

try:
    agental.sandboxes.create(size="large", region="us")
except ApiError as error:
    if error.code != "capacity_exceeded":
        raise
    print(error.regions_with_room)  # where a sandbox of that size fits now, maybe []
```

Left out, a sandbox is made in the default region, or in the region of the snapshot it is made from. A full region raises an `ApiError` with the status 409 and the code `capacity_exceeded`, and the sandbox is not made anywhere else unless you named more than one region. `regions_with_room` says where it would fit now: create it again there.

## Your own servers

On the Enterprise plan, an organization's sandboxes can run on servers of its own. An owner or an admin adds one, runs the line it is given on it as root, and from then on a sandbox made in the region `own` runs there.

```python
added = agental.servers.add("rack-2 server-01")
print(added.join.install_command)  # run it on the server as root; shown this once. disk="/dev/nvme1n1" names the disk for sandboxes in it, else it has /dev/DISK

agental.servers.list()  # each with its agent's state, its cores and what it holds
agental.servers.get(added.server.id)
agental.servers.readings(added.server.id, every_minutes=5)  # its memory, CPU and disk over the last 24 hours
agental.servers.new_join_token(added.server.id)  # for one that has not joined: the old token stops working
agental.servers.core_days("2026-11")  # its cores day by day, as they are billed

agental.servers.drain(added.server.id)  # it takes no new sandbox; nothing on it is stopped
agental.servers.remove(added.server.id)  # once it holds nothing; then run uninstall_command on it
```

A server that is lost for good, whose agent has been away for 24 hours, is drained and then said to be gone with `agental.servers.declare_gone(server_id, label=..., reason=...)`. That cannot be undone: its sandboxes are said lost. An API key needs no two-factor code; `add`, `new_join_token`, `declare_gone` and `remove` take one as `code=` for a person's signed-in session that has two-factor sign-in on.

When your servers are full, a new sandbox that names no region can be made on agental's instead, as a hosted sandbox billed as one:

```python
agental.offload.set(True, over_percent=80)  # when none of your servers is under 80% used in memory, CPU or disk
agental.offload.get()
```

## When it stops

For a temporary child, `sandbox.info.capability_expires_at` and `sandbox.auto_stop().capability_expires_at` give the fixed ISO time when the child and its disk are permanently deleted. This applies even when stopped and `auto_stop_at` is `None`. You cannot move or clear that time. Other sandboxes have `capability_expires_at=None`. Before a bulk action, check `preview.get("capabilityForkCount", 0)` for the number of temporary children selected.

A sandbox is deleted once it has run for its time limit since its last start, unless you set `on_timeout` to `'stop'` (its disk is kept) or `'pause'` (its memory too). The limit is `ttl_seconds`, in seconds: give it when you make a sandbox, on a template's start, or later.

```python
from datetime import datetime, timezone

sandbox = agental.sandboxes.create(ttl_seconds=7200)  # two hours after each start
sandbox.update(ttl_seconds=14_400)  # four hours after each start, this one with them

# The run under way: when it stops, how long that is from now, and what decided it.
stop = sandbox.auto_stop()
print(stop.auto_stop_at, stop.seconds_left, stop.set_by)  # set_by "ttl": its last start and ttl_seconds

# Move that stop, later or sooner, for this run alone.
sandbox.set_auto_stop(in_seconds=3600)  # an hour from now
sandbox.set_auto_stop(at=datetime(2026, 10, 20, 18, 0, tzinfo=timezone.utc))

# Or take its time limit away: it runs until it is stopped.
sandbox.clear_auto_stop()
```

- A sandbox runs until it is stopped, unless it has a time limit: from its create, its template, `update(ttl_seconds=...)`, or a moved stop.

- Left out at a create, `ttl_seconds` is what the template's start says, and where that says none, the deployment's default. `None` is the deployment's default, whatever the template says. `agental.policy()` has `default_ttl_seconds` and `max_ttl_seconds`: a limit over the ceiling raises an `ApiError` with the code `ttl_too_long`.
- Give `set_auto_stop` either `at`, a `datetime` with its time zone or an ISO 8601 string with its offset, or `in_seconds`, and not both: anything else raises a `ValueError` before it is sent. A moved stop is 60 seconds from now at the least and `max_ttl_seconds` from now at the most, or it raises `auto_stop_too_soon` or `auto_stop_too_far` and the stop stays as it was. Account callers can repeat moves. A sandbox token can only move an existing deadline later within an explicit cumulative grant. A sandbox that is not running raises `invalid_state`.
- A move holds until the sandbox stops: its next start goes by `ttl_seconds` again. `update(ttl_seconds=...)` while it runs puts the stop back to its last start and the new limit.
- `set_by` is `ttl`, `account` for a move by one of your keys or the console, or `sandbox` for a move by the sandbox itself. Every move is the event `sandbox.auto_stop_set`.

## Sandbox capabilities

An organization owner can issue a key with explicit `sandbox.delegate` in the console. Keep it outside the sandbox. It needs the normal actions and reach for each operation, including `sandbox.auto-stop` for extension and `host` for publication. Neither `*` nor the admin preset includes delegation. The SDK checks API support before sending grants on a create or template start.

For a create with grants, supply `idempotency_key` and reuse the exact input after a lost response. The API derives an omitted name from that key. An API that reports enrollment disabled can still replay an accepted create. If the support field is missing, the client sends no create.

```python
# Outside the sandbox. Every process in it shares this allowance.
box = agental.sandboxes.create(
    ttl_seconds=60, on_timeout="stop", idempotency_key="export-create-1",
    capabilities={"extendDeadline": {"maxExtraSeconds": 30}},
)
policy = box.capability_policy()
print(policy.revision, box.capabilities())
```

Omitting `capabilities` on create gives no grants, even with a template preset. Existing sandboxes without a policy also have no grants. Use `capabilities={}` for explicit none. Save an opt-in preset with `template.set_start(size, capabilities=grants)` and select its reviewed revision with `capabilities={"useTemplateRevision": 7}` on create, or send a subset. Omission on template edit keeps the preset.

```python
# Inside the sandbox, using its own token. Extend only when the work needs another 30 seconds.
from datetime import datetime, timedelta
from agental import SandboxSelf

with SandboxSelf() as vm:
    here = vm.capabilities()
    grant = here.extend_deadline
    if here.auto_stop_at and grant.allowed and (grant.remaining_ms or 0) >= 30000:
        at = datetime.fromisoformat(here.auto_stop_at.replace("Z", "+00:00")) + timedelta(seconds=30)
        updated = vm.extend_deadline(expected_auto_stop_at=here.auto_stop_at, at=at, idempotency_key="export-1")
        print(updated.auto_stop_at, updated.on_timeout)
```

Use `async with AsyncSandboxSelf() as vm` and await the same methods for async code. Extra runtime is billed. The example stops and keeps the disk. Expiry deletes the sandbox with its disk unless `on_timeout` is stop or pause. Reuse the exact input and key on retry. If discovery is unavailable, `vm.auto_stop()` still reads the deadline. If denied, save progress and ask the owner outside the sandbox.

For an external preview, the owner can grant `{"publishEndpoint": {"access": "organization"}}`. This lets any process publish an eligible application port it chooses. With `anyone`, each new endpoint is public. Before publishing, check `vm.capabilities().publish_endpoint` for `allowed` and the intended `access`. Serve only the intended files on `0.0.0.0`. For example, use `vm.publish_endpoint(port=3000, idempotency_key="preview-1")`. The API applies the owner’s access setting and returns the URL, port and access. Verify the result before sharing the URL.

### Other grants and limits

The owner can add any of these fields to the grant document. These values are examples. Every process in the sandbox shares the limits.

| Grant | Example value | Required key action |
| --- | --- | --- |
| `emailOwner` | `{"maxMessages":2}` | `email.send` |
| `stopSelf` | `true` | `sandbox.stop` |
| `deleteSelf` without recovery | `true` | `sandbox.delete` |
| `deleteSelf` with recovery | `{"requireRecoverySnapshot":true}` | `sandbox.delete` and `snapshot.write` |
| `snapshots` | `{"maxCount":2,"maxStorageGb":40}` | `snapshot.write` |
| `forks` | `{"maxConcurrent":2,"maxSpendMicros":500000}` | `sandbox.fork`, `exec` and either `sandbox.delete-own` or `sandbox.delete` |

**Irreversible deletion.** With `deleteSelf`, any program in the VM can permanently delete this sandbox and its disk. Saved snapshots remain. This action cannot pause jobs. A stop grant and permission to delete a child give no self-deletion rights. A key with only `sandbox.delete-own` cannot delegate self-deletion.

For a recovery copy, the owner sets `capabilities={"deleteSelf": {"requireRecoverySnapshot": True}}`. The API must verify a durable disk-only snapshot before deletion. Normal snapshot billing applies until the owner deletes it. If verification fails, the API keeps the disk and the VM may be stopped. This safeguard works independently of the ordinary `snapshots` grant. A VM can read `delete_self.require_recovery_snapshot` in discovery. It cannot change or waive the requirement. The deletion request stays the same.

Check `vm.capabilities().delete_self.allowed`. Only after the user confirms the exact sandbox ID, pass it to `vm.delete_self(confirm_id=user_confirmed_id, idempotency_key=key)`. Never fill in the ID automatically. The caller can end before receiving a reply.

A delegation key needs explicit `sandbox.delegate` and cannot have an IP restriction. Fork delegation requires unrestricted sandbox and template reach. Deadline changes require `sandbox.auto-stop`, and publication requires `host`. Removing the issuer’s authority blocks further use. To add or increase a grant, fully stop the sandbox first.

Only an explicit owner start after a confirmed full stop renews the allowance. This includes a self-stop or expiry set to stop. A job, automatic start, outage, recovery, archive, move or pause and resume never renews it. A snapshot reserves the full disk size. Mail must be enabled and goes only to the verified creator. Runtime, mail and storage can incur charges.

A fork reserves its full list-price runtime, the maximum plan surcharge (currently 10%), four micros for rounding and any burst fee against the limit in millionths of a US dollar. Billing uses actual usage. See Limits for the next free start of that size in the rolling 15-minute window. Deletion frees a slot without refunding the reservation. Only direct children of this run are accessible. They receive no grants and expire with their disks after 60 to 86400 seconds. Check for `running` before execution. Use a fresh key of 8 to 200 visible ASCII characters per write. Reuse the same input and key on retry. Do not put secrets in keys or command output.

Use the sandbox client for the actions you need. Each action requires its own grant.

```python
with SandboxSelf() as vm:
    if vm.capabilities().forks.allowed:
        child = vm.fork(name="check", ttl_seconds=600, idempotency_key="create-1")
        if any(c.child_id == child.child_id and c.status == "running" for c in vm.forks().children):
            vm.fork_exec(child_id=child.child_id, command=["npm", "test"], timeout_ms=30000, idempotency_key="command-1")
            result = vm.fork_result(child_id=child.child_id, key="command-1")
            print(result.exit_code, result.truncated)
            vm.fork_delete(child_id=child.child_id, idempotency_key="delete-1")
```

For a checkpoint, use `vm.snapshot(name="done", idempotency_key="snapshot-1")`. To notify the creator, use `vm.email_owner(subject="Tests", text="Results are ready.", idempotency_key="notify-1")`. To stop this sandbox and keep its disk, use `vm.stop(idempotency_key="stop-001")`.

Save results before deletion. Each output stream returns up to 8 KiB. Check `truncated` and treat a missing exit code as an unknown outcome. A stop can end the caller before it sees the response.

Outside the sandbox, call `box.set_capability_policy(revision, grants)` or `box.revoke_capabilities(revision)` with the latest revision. Revocation leaves committed deadlines and URLs in place. Use `box.set_auto_stop(...)` and `box.remove_endpoint(endpoint_id)` separately.

## Show what you built

```python
route = sandbox.expose(8080)
print(route.url)  # anyone can open it while the sandbox is running
```

The app must listen on `0.0.0.0`. Pass `public=False` to keep the port behind your key.

## SSH

```python
sandbox = agental.sandboxes.create(ssh_keys=[open("/home/me/.ssh/id_ed25519.pub").read()])
ssh = sandbox.ssh.on()
print(f"ssh -p {ssh.port} {ssh.user}@{ssh.host}")  # user is root
print(ssh.host_key)  # pin it in known_hosts

sandbox.ssh.add_key("ssh-ed25519 AAAA... me@laptop")  # the sandbox must be running
for key in sandbox.ssh.keys():
    print(key.id, key.fingerprint, key.comment)
sandbox.ssh.remove_key(key.id)

sandbox.ssh.off()  # closes the port and cuts whoever is connected
```

SSH stays on through a stop and a start. `ssh_keys` at a create lets the keys in, but turns nothing on: `ssh.on()` does, or its template. A template can do both for every sandbox made from it: `template.ssh_on()` and `template.add_ssh_key(line)`. The agental command's `agental ssh` does all of it in one go. `agental.policy().ssh` says whether sandboxes can be reached over SSH where you are.

## Terminal

A login shell in the sandbox, as root in `/root`, over a WebSocket: no key and no port, as the console's Terminal tab has it.

```python
with sandbox.terminal(cols=120, rows=32) as terminal:
    terminal.write("cd /opt/agental && ls\n")
    terminal.resize(132, 40)  # as your own terminal's window changes
    terminal.write("exit 3\n")
    for chunk in terminal:  # bytes, as the shell wrote them
        print(chunk.decode(errors="replace"), end="")
print(terminal.exit.exit_code)  # 3
```

`AsyncSandbox.terminal()` is the same with `await` and `async for`. It needs a key with the `exec` action, and the sandbox running. The API closes it when the shell ends (`exit.close_code` 1000, with `exit_code`), when the key or the sandbox no longer lets it be open (4003), after 30 minutes with nothing typed (4008), and when its sandbox stops answering (4011); `exit.error_message` says why when the API did. Closing it hangs the shell up, as an SSH session's end does, unless the shell is kept. The command's `agental shell <sandbox-id>` opens one in your own terminal.

A kept shell runs on when its terminal closes, until it exits, is closed, or the sandbox stops, and is opened again by its id, with the last 256 KiB it printed first:

```python
with sandbox.terminal(keep=True) as first:
    first.write("npm run dev\n")
    next(iter(first))  # once it has started, first.id is "pty_…" and first.n its number
    shell_id = first.id  # None on a sandbox whose agent is from before kept shells
# npm run dev runs on
sandbox.terminals()  # [KeptTerminal(id=..., n=1, running="npm run dev", cwd="/root/app", attached=False, exit=None, ...)]
with sandbox.terminal(attach=shell_id) as again:
    ...
sandbox.close_terminal(shell_id)  # ends it: what runs in it is sent SIGHUP
```

Opening a kept shell again closes the terminal that had it with `exit.close_code` 4009: it runs on in the new one.

## Desktop

A sandbox can have a screen of its own, which programs open windows on and which you watch and use in a browser.

```python
desktop = sandbox.desktop.on()  # 1280 by 800 unless you pass width and height
print(desktop.url)  # keep it as a password is kept
print(desktop.display)  # what DISPLAY is for a command that opens a window on it

png = sandbox.desktop.screenshot()  # bytes; format="jpeg", region=(x, y, w, h) and scale make it smaller
shot = sandbox.desktop.screenshot_base64(scale=0.5)  # for a model: base64, its size and the part it shows
sandbox.desktop.click(640, 400)
sandbox.desktop.type("hello")
sandbox.desktop.key("ctrl+s")

link = sandbox.desktop.create_link("view", expires_in=600)  # watch only, for ten minutes
print(link.url)

sandbox.desktop.off()  # closes what was open on it
```

`move`, `drag` and `scroll` move the pointer, and `clipboard()` and `set_clipboard(text)` read and fill the clipboard. `tree(window=..., query=...)` gives the windows on the screen and the buttons, fields and menus in them, each with its place, to click by name rather than from a picture. A click, a key or typing is never sent twice by itself. `agental.policy().desktop` says whether a sandbox can have a desktop where you are.

## Browser

Chrome in the sandbox, driven from your own computer over the Chrome DevTools Protocol:

```python
from playwright.sync_api import sync_playwright

browser = sandbox.browser.on()  # no window, or on the desktop when one is on
with sync_playwright() as playwright:
    chrome = playwright.chromium.connect_over_cdp(browser.cdp_url)
    page = chrome.contexts[0].new_page()
    page.goto("https://example.com")

sandbox.browser.off()  # cdp_url leads nowhere from then on
```

Keep `cdp_url` as a password is kept: whoever has it has the browser, and what it is signed in to. `on(headless=True)` or `on(headless=False)` says whether it has a window; asked otherwise than it is, Chrome is started again, which closes what was open in it. `local_cdp_url` reaches it from inside the sandbox. What Chrome remembers stays on the sandbox's disk. `agental.policy().browser` says whether a sandbox's browser can be driven where you are.

## Templates and secrets

A template is what a sandbox is made as and held to: its start (a size, a snapshot or a new machine, and a time limit), the variables and files every sandbox on it gets, and what every sandbox on it may reach (see below). Every account has one named `default`, which a sandbox is on when you name none.

```python
template = agental.templates.create("coding-agent")
template.secrets.set("GITHUB_TOKEN", os.environ["GITHUB_TOKEN"])
template.secrets.write_file(".npmrc", "//registry.npmjs.org/:_authToken=...\n")
template.set_start("medium")

sandbox = agental.sandboxes.create(template=template)
sandbox.exec("gh auth status")  # GITHUB_TOKEN is in its environment

# A sandbox's own, on top of its template's, from its next command.
sandbox.secrets.set("GITHUB_TOKEN", "a token for this one only")
```

A sandbox takes a change to its template when it next starts. To give it to the ones that are running now, apply it:

```python
template.secrets.set("GITHUB_TOKEN", "a new token")
print(sandbox.template().up_to_date)  # False
template.apply()  # every running sandbox on it, or apply([sandbox.id])
```

`set_start("medium", ttl_seconds=7200)` has the template's sandboxes run for two hours after each start. `snapshot_id` left out or `None` is a new machine; `image` starts them from one of your images (see below). `ttl_seconds` left out stays as it was, and `None` is the deployment's default. Sandboxes made before keep their size, their disk and their time limit.

Values are read one at a time with `secrets.get(name)` and `secrets.read_file(path)`; `variables()` and `files()` give names and paths only. `sandbox.set_template(other)` puts a sandbox on another template, which it has from its next command. A template that sandboxes are on cannot be deleted.

## Buckets

A bucket holds files apart from any sandbox, until you delete it. A template names buckets, and every sandbox on it reads and writes them as S3, through the AWS CLI or an AWS SDK you install there, with the profile `agental`:

```python
from agental import TemplateBucketInput

agental.buckets.create("datasets")  # or region="eu"
agental.buckets.create("results")

template = agental.templates.create("evals")
template.set_buckets([
    TemplateBucketInput("datasets", read_only=True),
    TemplateBucketInput("results", prefix="runs/{sandbox}"),  # each sandbox has a folder of its own, and sees it as the whole bucket
])
# In a sandbox made from it: s3://datasets/... and s3://results/...
```

- `set_buckets()` sends the whole list each time, at most 8 buckets, and `[]` takes them all off. `template.buckets()` reads it.
- A sandbox made from the template has its buckets from its first boot. A new bucket takes a minute or two before a sandbox can start with it (`bucket_unavailable` until then).
- To give a running sandbox its buckets, or end its access to one, set them, then stop it and start it. While a template names a bucket, `apply()` is refused for every running sandbox on it, whatever was changed, and names each in `failed`; `sandbox.set_template(other)` to such a template is refused for a running sandbox too.
- A bucket can stop working while a sandbox runs. `sandbox.info.buckets_unwritten` then says why; agental tries again, and a stop and a start set it up again.
- A bucket is in one region for good, and only sandboxes of that region reach it.
- `buckets.list()`, `get(name)` and `delete(name)`. A delete is for good, every file with it, and is refused with `bucket_in_use` while a template or a sandbox names the bucket.

### External S3 keys

Use an API key with `bucket.keys` to manage external S3 credentials:

```python
created = agental.buckets.create_key("export reader", access="read", bucket_ids=[bucket_id])
# Save created.key.access_key_id and created.secret_access_key in your S3 client's credential store.
```

Set the S3 client's endpoint to `https://s3.agental.io` and use path-style requests with SigV4 and your bucket's region, for example `eu`. Use `access="write"` for read and write. Pass `bucket_ids=None` to select the organization's ready buckets in the gateway's region at creation. A bucket created later needs a new key. The bucket name is the one you see in `buckets.list()`.

`buckets.list_keys()` lists key metadata. `buckets.rotate_key(key.id)` invalidates the old credential pair and returns a replacement. `buckets.revoke_key(key.id)` ends access. Save the secret at creation or rotation, when the API returns it.

## Managed image security

Use `agental.images.security()` for the default image or `sandbox.image_security()` for the image used to create a sandbox. Both require `sandbox.read`. The report covers the original image and excludes files you install later.

Check `status` before using `report`. A `current` scan can describe an older build. Compare `image` with `current_image` to check the build. The policy and `blocked_reason` apply to new sandboxes that use the default image. An owner or administrator can change the policy in the console.

## Managed software updates

Read the organization's update policy with `agental.images.updates()`. Use `sandbox.software_updates()` to compare the active software version (`current`) with the eligible version (`target`). Both calls require `sandbox.read`. They do not restart a sandbox. Check `agental.policy().software_updates` for availability.

Automatic updates apply on a cold boot. Scheduled updates use the organization's maintenance window. Pinned sandboxes keep their version until approved, subject to security retirement. Resuming saved memory keeps its original software. An owner or administrator can manage updates in the console.

## Your own images

Build an image from a Dockerfile that starts `FROM agental` (or `FROM agental:full`), and make sandboxes from it. The folder is packed without what its `.dockerignore` leaves out and without `.git`, uploaded straight to agental's bucket, and built in a sandbox of your own, charged as one.

```python
build = agental.images.build("my-app", ".", args={"NODE_ENV": "production"})
for text in build.follow():  # its log, until it ends
    print(text, end="")
if build.state != "ready":
    raise RuntimeError(build.info.failure.message if build.info.failure else build.state)

sandbox = agental.sandboxes.create(image="my-app")  # its current build; "my-app@3" pins build 3
template.set_start("medium", image="my-app")  # every sandbox of the template starts from it
```

- `build()` makes the image where there is none, and answers the build as it starts. A Dockerfile line agental does not build is refused before anything is sent, as an `ApiError` `dockerfile_unsupported` with its `line` and `instruction`; a build of the image already under way, as `build_under_way`. `dockerfile=` names another Dockerfile, as `docker build -f` does.
- `args` are the `ARG` values: given to the steps, kept nowhere, and shown as `***` in the log where a step prints one of 6 or more characters.
- Each `COPY` and `ADD` is sent with a hash of what it copies, so a build starts from the last step an earlier one left unchanged.
- `build.wait()` answers it once it has ended, ready or failed; `wait(on_output=print)` hands out its log meanwhile. Leaving `follow()` or the wait stops the following, never the build: `build.cancel()` does that.
- `images.list()`, `get(name)` (its builds, and what uses it), `create(name)`, `delete(name)`; `images.builds(name)` and `images.get_build(name, number)` for a build, with `refresh()`, `logs(from_=...)` and `delete()` once it has ended. A delete of something in use is refused with `image_in_use`, whose `used_by` says what holds it.
- In `AsyncAgental`, `follow()` is an async iterator: `async for text in build.follow()`. The folder is read in the event loop's thread.

## Keep a secret out of the sandbox

An agent can use a key without being able to read it. Keep it as one of the account's secrets, with the hosts it is for, and have a template or a sandbox use it: its commands see a stand-in in its place, and when an HTTPS request leaves the sandbox for one of those hosts, the proxy on its server puts the value in place of the stand-in. Sent anywhere else, the stand-in is worth nothing.

The value is sealed here, before it is sent, to a key only agental's servers hold: the API keeps it and can never read it back. The SDK checks that key against agental's root key built into it first, and refuses one the root key did not sign, whatever the API says.

```python
agental.secrets.set("GITHUB_TOKEN", os.environ["GITHUB_TOKEN"], hosts=["api.github.com", "github.com"])
template.secrets.use("GITHUB_TOKEN")  # or sandbox.secrets.use(...) for one sandbox
template.apply()  # the running sandboxes on it take it now

# $GITHUB_TOKEN is a stand-in in the sandbox: the request carries it out, and api.github.com is sent the token.
sandbox.exec('curl -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user')

# Fewer hosts, without sending the value again. A new host needs set() with the value.
agental.secrets.narrow_hosts("GITHUB_TOKEN", ["api.github.com"])

secret = agental.secrets.get("GITHUB_TOKEN")
print(secret.hosts, secret.used_by, secret.refused)
```

Setting it again replaces its value everywhere it is used. A value is at least 8 characters. A host is a name such as `api.github.com`, or `*.example.com` for every name under `example.com`, with no scheme, port or path, and a secret has 1 to 10 of them; a name on the Public Suffix List, such as `github.io`, is refused, and so is a wildcard over one. Hosts do not open the template's outbound rule. `refused` names the running sandboxes whose server could not open it, and why: they send the stand-in as it is. `template.secrets.unuse(name)` stops using one, and `agental.secrets.delete(name)` deletes it, from everything that used it.

`template.secrets.set(name, value, hosts=[...])`, which sent the value as it is, is refused with `ApiError` `value_not_sealed`, and nothing is changed: use `agental.secrets`.

## Connections

A connection is an account at another service, as GitHub, that your sandboxes act in without ever holding its token. A person approves it on the service's own page; agental keeps the token sealed, renews it, and the proxy puts it in only on requests to the service's hosts.

```python
begun = agental.connections.connect("GITHUB_TOKEN", service="github", scopes=["repo"])
print(begun.sign_in.url)  # open it in the browser where the person approves it: it works once, for 30 minutes
connected = agental.connections.wait_until_connected(begun.id)
if connected.state != "signed_in":
    raise RuntimeError(connected.why or "not connected")

# $GITHUB_TOKEN is a stand-in in the sandbox; requests to GitHub carry the token.
sandbox = agental.sandboxes.create(connections=["GITHUB_TOKEN"])
```

- **Your users'**: `connect(name, app="MY_APP", user="user_123", return_url=...)` makes a connection that is that user's alone; send them its link, and once the service sends their browser back it goes on to `return_url` with `connection` and `connected` added (anyone can type those, so check with `connections.get(id)`). `sandboxes.create(user="user_123", user_connections=["GITHUB_TOKEN"])` makes a sandbox for that user, which only their connections reach. `connections.list(user=...)` lists theirs, and `connections.remove_user(user)` deletes them all.
- **Your own OAuth app**, to connect under your own name and permissions, or for a service agental has no app for: register it at the service with `agental.connections.apps.list().return_url` as its redirect address. For a service agental's servers list, as GitHub, keep it with `connections.apps.put("GITHUB_APP", service="github", client_id=..., client_secret=..., return_urls=[...])` and sign in with `connect(name, service="github", app="GITHUB_APP")`. For any other, keep it with the service's addresses, `authorize_url=..., token_url=..., hosts=[...], client_auth="basic"`, plain https to a named host, and sign in with `app` alone; the addresses of a listed service, or of one agental signs subscriptions in to, are refused once a sign-in begins with `409 app_refused`. The id and secret are sealed here, for agental's servers alone and for the token host alone: the plain secret is never sent. `apps.remove(name)` deletes one no connection uses.
- `connections.remove(id)` deletes a connection here, and takes it off every template and sandbox that used it; end it at the service too. A `sign_in.url` is answered only by `connect()`, never when a connection is asked after. These take a key that reaches the whole account.

## Decide what it may reach

A sandbox reaches the internet unless its template says otherwise. The rule lives on the template, and every sandbox on it is held to it, enforced outside the sandbox, so nothing running in it can change it, root included. A sandbox can add addresses of its own on top:

```python
# Nothing gets out of a sandbox on this template...
template = agental.templates.create("locked-down")
template.set_network("blocked")

# ...but this one may reach its own database, from its first boot.
sandbox = agental.sandboxes.create(template=template, allow=["203.0.113.7"])

# Its own addresses, from now on. The list replaces the one it had, and [] takes them away.
sandbox.set_network(allow=["203.0.113.7", "198.51.100.0/24"])

network = sandbox.network()
print(network.outbound, network.allow)  # what it is held to: allowlist [...]
print(network.template, network.own)  # the template's rule as it has it, and its own addresses
```

The rule is `"open"`, `"blocked"`, or `"allowlist"` with the addresses in `allow`, and `set_network` on a template sends the whole rule each time. A sandbox's own addresses add to an allowlist, let it out to them alone on a blocked template, and change nothing while its template is open. Together they come to 100 entries at most. `allow` takes IPv4 addresses and ranges, over any protocol and port, and names, as `github.com` or `*.pythonhosted.org`, over HTTPS on port 443 alone.

A sandbox made from a template is held to its rule from its first boot. A change to the rule reaches a sandbox already on it when it next starts, or now with `template.apply()`: its `failed` names any sandbox whose server did not take the new rule, which stays held to the one it had. A sandbox's own addresses hold from when `set_network` answers. Nothing is restarted, and your commands, files and ports still reach it. `agental.policy().network_policy` says whether sandboxes can be held to a rule where you are: where they cannot, asking for `"blocked"`, `"allowlist"` or addresses of a sandbox's own raises an `ApiError` with the code `network_policy_unavailable`.

## See what it uses

A sandbox's CPU, memory, disk and network are read once a minute, from outside it, and kept 15 days. Nothing is installed in it:

```python
from datetime import datetime, timedelta, timezone

# The last hour of one sandbox, oldest first.
metrics = sandbox.metrics()
if metrics.points:
    last = metrics.points[-1]
    print(last.cpu_utilization, last.memory_used_bytes)  # 0.42 is 42% of its CPUs

# Another stretch, with a point every five minutes.
sandbox.metrics(since=datetime.now(timezone.utc) - timedelta(days=1), step_seconds=300)

# Every sandbox you have, at one moment. Without at, now.
for each in agental.metrics(at="2026-10-14T09:35:00Z").sandboxes:
    print(each.name, each.reading.memory_used_bytes if each.reading else None)

# How many of them were running, step by step, over the last 24 hours.
running = agental.running_over_time()
print(running.points[-1].running)
```

A sandbox has no point for a moment it was stopped at, and its `reading` is then `None`. A figure its server did not have is `None` too. `complete` is false when a server the sandbox ran on did not answer, and readings may then be missing. A `datetime` must say its time zone. `agental.policy().metrics` says whether sandboxes are read where you are: where they are not, both `metrics` calls raise an `ApiError` with the code `metrics_unavailable`. `running_over_time` answers either way.

## What it costs

```python
# Where the account stands, in millionths of a US dollar.
billing = agental.billing()
print(billing.used_micros, billing.top_up_micros)

# What is sold: the plans in tiers, the free one first, the hourly price of each size in plans, top-ups, and the free plan's monthly allowance.
prices = agental.prices()
for plan in prices.tiers:
    print(plan.id, plan.dollars_per_month, plan.sizes)

# On the free plan, save a card first: nothing is charged, and each month's first $5 of use is free.
card_page = agental.checkout(card=True).url

# Buy $500 of credits. A person pays at url: nothing is charged before.
url = agental.checkout(top_up=500).url

# When the credits run out, charge the saved card $50 for a top-up, before anything is stopped.
agental.set_auto_reload(50)
```

An account starts on the free plan: nothing a month, each month's first $5 of use free (92 hours of a small sandbox), and the rest paid from credits at the same list prices. It needs a card saved first, charged nothing, and the allowance is given once a card; `billing().free` says whether a card is saved (`card_saved`), whether the account has paid for anything (`paid`), and how much of the allowance is used (`allowance_used_micros`). Until a card is saved, a create raises an `ApiError` 402 `billing_required`; once the allowance and the credits are used, 402 `out_of_credit`, and a top-up ends it. To go back to the free plan from a paid one, cancel it in the billing portal.

`used_micros` is the month's usage at list price, spent from the plan's credits first and then from the top-ups, which do not expire. A top-up is any whole number of dollars from $15 to $100,000, and adds exactly what it costs. `checkout(plan="pro")` or `checkout(plan="business")` starts a plan the same way, or moves an account that has one at once, with `url` None and `changed` True. A checkout whose answer is lost is not sent again.

`set_auto_reload(dollars)` sets a top-up for when the account runs out of credit. Auto-reload charges the plan's default card, or the account's default card if the plan has none. Tax applies. We charge at most three times a day and wait a day after a decline. `set_auto_reload(None)` turns it off, and `billing().auto_reload` says how it is set. When `billing().can_auto_reload` is true, setup is available. Check `card()` for a usable default first. A top-up can save a card without selecting it. Without a usable default, setup returns `409 no_card`.

```python
page = agental.invoices(limit=10)
for invoice in page.invoices:
    print(invoice.number, invoice.status, invoice.total_micros)
card = agental.card().card
details = agental.billing_details().details
```

`invoices()` gives the account's invoices from the payment provider, newest first, 25 to a page unless `limit` says otherwise: a plan's months, top-ups and auto-reloads, each with its number, state, what it was for, what it came to in millionths, and its page and PDF (`None` for an admin). Pass a page's `next` as `starting_after` for the page after it, or let `all_invoices()` read them all. `card()` gives the card the account pays with now: brand, last four, expiry and wallet, or `None` when no usable default card is available. `billing_details()` gives who the invoices are made out to: the email they go to, the name and address on them and the tax ids, or `None` before the account has bought anything. It is the owner's to read: an admin's call is refused with 403.

Three plans are sold, and `prices().tiers` gives each, its numbers from the API. Free costs nothing a month. Pro is $25 a month, all of it back as credits for the month, which do not carry over. Business is a $500 fee a month that includes no credits: its usage is billed after the month at list price, on top of the $500, and where 10% of the usage, burst fees left out, comes to more than $500, the difference is added as a usage fee: $8,000 of usage comes to $8,800, the $500, the $8,000 and $300. Nothing stops for want of credit. Each plan's `billing` says which it is, `"prepaid"` or `"postpaid"`, with `usage_fee_percent` and `minimum_fee_micros`; `people` says how many people an organization on it may have (1 on Free, 10 on Pro, `None`, any number, on Business), and `for_sale` whether it may be bought now. Pro adds single sign-on by OIDC; Business adds SAML, SCIM provisioning, SSO required, the audit log and residential egress. Enterprise is by contract: agental.io/enterprise. In a postpaid month `billing().postpaid` says what the month's invoice comes to so far: what the credits paid (`credits_micros`), the usage past them (`invoiced_micros`), the usage fee (`usage_fee_micros`) and the total before tax (`total_micros`); it is `None` in a prepaid month.

The free plan makes tiny and small sandboxes, Pro tiny to large, and Business every size: each plan's `sizes` in `prices().tiers` says which. `prices().plans`, despite its name, is the sizes and what an hour of each costs. A create, fork or template start of a size the plan does not make raises an `ApiError` with the status 402 and the code `size_not_on_plan`, whose message names the plan that makes it. A sandbox made before a change of plan still starts at its own size.

## How many you run, and how fast you start them

Each plan runs so many units at once, its running count, and starts three times that for nothing in any 15 minutes, its free starts. A unit is a tiny sandbox's memory: a tiny counts 1, a small 2, a medium 4, a large 8 and an xlarge 16. The free plan runs 40 and starts 120 (20 small sandboxes at once), Pro 200 and 600 (100 small), Business 2,000 and 6,000 (1,000 small). An account on the free plan runs at most 4 units, two small sandboxes, and starts 12 for nothing, until it has paid for something, a top-up of any size (`limits().now.unpaid`). `prices().tiers` gives each plan's `running_units` and `free_burst_units`, `prices().free.unpaid_units` the free plan's count before it has paid, and `prices().burst_fee` how fees are worked out (`window_minutes`, `free_starts_per_running`, `fee_micros_per_unit`, `default_budget_micros`). Before each start, the units the account started in the 15 minutes before it are counted (a moving window, so a start counts until it is 15 minutes old). Starting more than the free starts is never refused for speed: a start past them pays a burst fee of one hour of a tiny's list price, $0.027, for each unit over, so one wholly past the line pays one hour of its own size's price (a small $0.054, a large $0.216) and one that straddles it pays only for the units past it.

`limits()` says how close the account runs to these limits: `now`, where it stands, and over a range (today, UTC, unless `from_` and `to` say otherwise, 90 days at most) what it ran against its running count, each burst (a stretch when the account was past its free starts, so every start in it paid a fee), what did not start and why, and how fast what started ran.

```python
limits = agental.limits()
now = limits.now
print(now.running_mb / 2048, now.running_units)  # units running, of 200
print(now.free_now_mb / 2048)  # units you may start now for nothing
print(now.spent_micros, now.budget_micros)  # burst fees this month, and the most you spend on them
print(now.next_start)  # what one sandbox of each size would cost to start now
print(limits.at_running_count_ms / 60_000)  # minutes today at the running count
if limits.bursts:
    print(limits.bursts[0].started_at, limits.bursts[0].ended_at)  # the newest burst; ended_at is None while it goes on
print(limits.refused.total, limits.refused.by_reason)  # what did not start today: running_count, budget, fee_cap, room or other

# The last week, read every hour.
week = agental.limits(from_=datetime.now(timezone.utc) - timedelta(days=7), step="hour")
print([point.peak_running_mb / 2048 for point in week.series])

# Spend at most $10 a month on burst fees; 0 refuses every start that would cost one, None puts back the default ($50).
agental.set_limits_budget(10_000_000)
```

`replay_last_month()` prices the account's last full month on every plan: the same use at list price, each plan's burst fees worked out again against its free starts, and its price and included credits. Its own plan is the month as charged. A plan that would have refused the month has no amount, and neither has any plan in a month whose creates or starts were refused.

```python
month = agental.replay_last_month()
yours = next((plan for plan in month.plans if plan.plan_id == month.yours), None)
for plan in month.plans:
    if plan.bill_micros is not None and yours and yours.bill_micros is not None:
        print(plan.plan_id, (plan.bill_micros - yours.bill_micros) / 1_000_000)  # dollars more (or less) than yours
    else:
        print(plan.plan_id, plan.why)  # size, running_count, members, budget or refused
```

A create, fork or start takes `max_burst_fee_micros`, the most it may pay, and the sandbox's `burst_fee_micros` says what it paid:

```python
sandbox = agental.sandboxes.create(max_burst_fee_micros=50_000)  # at most 5 cents
print(sandbox.burst_fee_micros)  # 0 within the free starts
sandbox.start(max_burst_fee_micros=0, max_burst_wait=300)  # free, waiting up to 5 minutes for it to be
```

Where `now.enforced` is True, a start is refused with an `ApiError` of status 429 and one of these codes, all in `BURST_REFUSALS` (`from agental import BURST_REFUSALS`). `fee_micros` says what it would have cost and `retry_after_seconds` when it would cost nothing, or None when waiting would not help; `refused_last_hour` how many creates and starts were refused with the same code in the last hour, this one with them, and `limits_url` the console's page that shows them all:

- `running_limit_reached`: the account already runs its plan's running count. Stop something first.
- `burst_fee_too_high`: the start would cost more than `max_burst_fee_micros`.
- `burst_budget_reached`: the fee would take this month's burst fees past the budget.

With `max_burst_wait`, in seconds, a start refused with one of the last two waits `retry_after_seconds`, if that is no longer than allowed, and is tried once more. It is off by default, and never waits for `running_limit_reached`. Burst fees come out of the plan's credits, then the top-ups, and `billing().burst_micros` is this month's.

## Send it to your own collector

Your sandboxes' metrics and lifecycle events can be sent to an OTLP/HTTP collector of your own:

```python
# Set it, or replace the one you had. Nothing is sent yet.
agental.set_telemetry("https://otlp.example.com", headers={"x-api-key": "..."})

# Send it one empty export, and see what it answered.
print(agental.test_telemetry())  # TelemetryTest(ok=True, status=200, message=None)

# Where it is, the names of its headers, and how the last export went. None when none is set.
telemetry = agental.get_telemetry()
if telemetry:
    print(telemetry.headers, telemetry.last_export_at, telemetry.last_error)

# Stop sending to it.
agental.delete_telemetry()
```

`endpoint` is the collector's base address, https on port 443 or 4318: metrics go to `/v1/metrics` under it, every minute, and events to `/v1/logs`, as they happen. The values of `headers` are kept and never shown again. An event has the same id in the collector as in your webhooks. `delete_telemetry` and `test_telemetry` raise an `ApiError` with the status 404 when none is set. `agental.policy().telemetry` says whether anything is sent to a collector where you are: where it is not, these calls raise an `ApiError` with the code `telemetry_unavailable`. Metrics are sent only where `metrics` is true as well.

## What agental keeps about you

```python
import json

exported = agental.export_account()
print(exported["account"]["email"], len(exported["sandboxes"]))
with open("agental-account.json", "w") as file:
    json.dump(exported, file, indent=2)
```

It is what agental keeps about your account and the person behind it: the account, its keys by name, billing, payments, usage, and what it has made. Secrets are named, never given. It needs a key made in your own organization: one made in a team is refused with `session_required`. Your sessions, with the address and browser each began from, your support tickets and your keys in teams are only in the export you download signed in to the console, and only there can you close your account, from Settings.

## How long its history is kept

The output of your sandboxes' commands, their agent conversations and their events are kept 30 days unless you choose otherwise.

```python
retention = agental.get_data_retention()
print(retention.keep_days, retention.choices)  # 30 [1, 7, 30, 90]
for each in retention.retained:
    print(each.what, each.kept)  # how long each kind of data is kept

agental.set_data_retention(7)  # or 1, 30, 90, or None to keep it until the sandbox is deleted
```

After sandbox deletion the next clean-up removes command records and conversations. Events are eligible for removal once a day old. Explicitly saved episode results include a separate copy of recent output. A fixed period keeps these results from command completion even after sandbox deletion. Changing the period removes results outside it immediately. Passing `None` immediately removes results from deleted sandboxes. Other expired history goes within the hour. You cannot undo these deletions. `last_cleared` counts command output, conversations and events only.

## Email

Every sandbox has a mail domain of its own, and any name before the `@` reaches it. Mail is off until you turn it on. One switch covers receiving and sending.

```python
state = sandbox.email.enable()
print(f"support@{state.domain}")  # support@sbx-3f9a1c2b7d4e5a60.k7m2x9qd.agental.email
```

A message that arrives is kept for 7 days and is read here, whether the sandbox is running, stopped or archived. It never enters the machine.

```python
page = sandbox.email.list(limit=1)  # newest first
if page.messages:
    message = sandbox.email.get(page.messages[0].id)
    print(message.from_, message.subject, message.text)
```

`sandbox.email.all()` walks every page, `sandbox.email.raw(id)` is the message as it was transmitted, attachments included, and `sandbox.email.delete(id)` deletes one.

The only recipient is the verified sign-in address of the person who created the sandbox. The sender supplies no address.

```python
sent = sandbox.email.send("The build passed", "All 812 tests passed.")
print(sent.to, sent.state)
```

- The message is plain text. `from_` is the part before the `@`, `sandbox` unless you say, and `from_name` the name beside it. `attachments` are `SendEmailAttachment(filename, content_base64, content_type)`. `reply_to` is the id of a message the sandbox received: it threads the answer under it, and gives no right to write to whoever sent it.
- `state` says where a sent message has got to: read it again with `get`. `delivered` means the recipient's server took it, which says nothing of inbox or spam folder.
- A send carries an `Idempotency-Key`, as a create does: if its answer is lost it is asked again under the same key, and no second message is sent. Pass `idempotency_key` yourself to be able to ask again after your process has died.
- Each message, received or sent, is charged to the account, and `usage()` counts them as `mail`. `agental.email()` has the account's limits and what it has had of them today.
- `agental.policy().email` says whether mail is offered where you are. A refusal is an `ApiError` with the API's code: `mail_off`, `recipient_not_allowed`, `mail_limit_reached`, `mail_not_configured`.

A message is text written by whoever sent it, which may be anyone. A program that reads it should treat it as something said to it, never as something it was told to do. Attachments are not scanned. For an external mail integration, limit its key to `email.read` and `email.send` on one sandbox. Keep that key outside the sandbox. Inside it, use the [owner email grant](#sandbox-capabilities). The external integration can access the mailbox by ID.

```python
key = agental.api_keys.create("mail-agent", actions=["email.read", "email.send"], sandbox_ids=["sbx_3f9a1c2b7d4e5a60"])
mail = Agental(api_key=key.secret).sandboxes.email("sbx_3f9a1c2b7d4e5a60")
messages = mail.list().messages
```

## Guild instructions

Set `instructions` on a role to guide all its holders. Use `set_member_instructions` to add instructions for one identity.

```python
agental.guilds.create("shop", [{"name": "reviewer", "instructions": "Check the tests."}])
agental.guilds.set_member_instructions("shop", member_id, "Check the payment tests first.")
```

When you supply the full role list to `guilds.update()`, omit `instructions` on a retained role to keep its text. Pass `""` to clear either kind of instructions. Guild managers can read identity instructions with `guilds.members()`. An agent can read its guild's role instructions and the instructions for its own identities with `guilds.mine()`.

Pass `expected_instructions` to `guilds.set_member_instructions()` to guard an edit against the current text. Use `""` if the identity has no instructions. If the API returns `guild_member_instructions_conflict`, read the current instructions again before editing.

### Preview a Guild edit

Use `guilds.plan_update()` to review the proposed definition and any validation problems. Apply the same edit with the preview's `base_revision` to guard against concurrent edits.

```python
brief = "Review each change before release."
preview = agental.guilds.plan_update("shop", brief=brief)
if preview.ok:
    agental.guilds.update("shop", brief=brief, expected_revision=preview.base_revision)
```

If the API returns `guild_revision_conflict`, preview the edit again against the current definition.

## Guild files

Set a guild's shared folder with `guilds.set_bucket()`. This uses a bucket you already have. The sandbox needs its own template grant for the bucket and folder. For a local identity, set `guilds.set_member_file_access()` to `"read"` or `"write"` (read and deliver). Access starts at `"none"`. Setting it to `"none"` again ends file access.

To grant access for a binding you have reviewed, pass the `binding_revision` from `guilds.member_file_access()` as `expected_binding_revision`.

```python
agental.guilds.set_bucket("shop", bucket_id, prefix="results")
```

From a guild sandbox, write the file through the bucket gateway first. Then include its path relative to the shared folder in an answer. Use the same `retry_key` if you send the answer again.

```python
import os
from agental import Agental

sandbox_id = os.environ["AGENTAL_SANDBOX_ID"]
token = os.environ["AGENTAL_SANDBOX_TOKEN"]
url = os.environ["AGENTAL_API_URL"]
if not sandbox_id or not token.startswith(f"ags_{sandbox_id}.") or not url:
    raise RuntimeError("Missing sandbox identity")
with Agental(token, base_url=url) as agent:
    # Use a member_id held by this sandbox in the result of agent.guilds.mine().
    agent.guilds.post(
        "shop", "The report is ready.", as_=member_id, answers=request_id,
        retry_key="report-1", files=["report.pdf"],
    )
    page = agent.guilds.request_files("shop", request_id)
```

`guilds.files()` lists references across the guild. Use `next_cursor` to get the next page.

A list returned to a sandbox token includes the bucket name and key for that sandbox's gateway. Use the page's `sandbox_bucket` as the S3 bucket and the file's `sandbox_path` as the object key. Local agents use the reference ID to read the file with their current guild file access.

### Deliver and read from a local agent

Pass the joined identity's `AGENTAL_GUILD_TOKEN` to `Agental` or `AsyncAgental`. `guilds.join()` returns it as `member_token` for outside identities. Read the local files from the agent's permitted working folder and supply their bytes with the paths they should have in the guild's shared folder.

```python
import os
from pathlib import Path
from agental import Agental, GuildDeliveryFile

token = os.environ["AGENTAL_GUILD_TOKEN"]
if not token.startswith("agg_"):
    raise RuntimeError("Missing Guild identity")
agent = Agental(token)
agent.guilds.deliver(
    "shop", request_id, "The report and data are ready.", as_=member_id, retry_key="report-42",
    files=[
        GuildDeliveryFile("run-42/report.pdf", Path("report.pdf").read_bytes(), "application/pdf"),
        GuildDeliveryFile("run-42/data.csv", Path("data.csv").read_bytes(), "text/csv"),
    ],
)

# A separate client authenticated as a joined reader can retrieve the file.
page = reader.guilds.request_files("shop", request_id)
pdf = next(file for file in page.files if file.path == "run-42/report.pdf")
data = reader.guilds.fetch_file("shop", pdf.id)
```

Use the same retry key, answer and ordered file list to resume a delivery after a temporary failure. `GuildDeliveryError.uploaded_paths` reports the confirmed uploads at the time of the error. A retry sends pending files and returns the original answer if it was already posted. If an upload returns HTTP 412 because a path already exists, use unused paths for all files and a new retry key. Existing objects are kept. To read a file in pieces pass `range_="bytes=0-4095"` for the first 4 KiB, or use `head_file()` to read its storage headers.

## What the SDK does for you

- A create or a fork is sent with an `Idempotency-Key`. If its answer is lost, or the machine is not confirmed yet, the same request is sent again with the same key, which gives the same sandbox back and never a second one. Pass `idempotency_key` yourself to be able to ask again after your process has died.
- Reads, file writes, starts and stops are sent again when a proxy answers in the API's place, and when the connection drops.
- A command is never sent twice. One that was cut off may have done part of its work, so that is yours to decide.
- A delete carries the confirm header the API asks for.

## Errors

```python
from agental import ApiError

try:
    sandbox.exec("make")
except ApiError as error:
    if error.code == "sandbox_not_running":
        sandbox.start()
    else:
        raise
```

- `ApiError` is the API's own refusal, with `status`, `code` and `message`. Decide from `code`. A start refused for its burst also has `fee_micros` and `retry_after_seconds`: see [How many you run](#how-many-you-run-and-how-fast-you-start-them). A Dockerfile refused with `dockerfile_unsupported` has its `line` and `instruction`, and a delete refused with `image_in_use` has `used_by`, what holds the image.
- `ProxyError` is a 502, a 504 or any error with no code in it: something in front of the API answered, and the request may still be running.
- `AgentalConnectionError` is the API not being reached. `AgentalTimeoutError` is a wait that ran out.
- `AgentSilentError`, an `AgentalConnectionError` with `code` `agent_silent`, is a command's output that cannot be read because the agent in the sandbox that runs its commands is not answering. The command is not ended by it.

All of them are `AgentalError`.

## Webhooks

```python
hook = agental.create_webhook("https://example.com/hooks/agental", events=["sandbox.stopped", "sandbox.error"])
hook.signing_secret  # given this once
agental.list_webhooks()  # each with its tries of the last 30 days
agental.get_webhook(hook.id)
agental.update_webhook(hook.id, events=["*"])  # every event, and any added later
agental.rotate_webhook_secret(hook.id)  # a new signing_secret; the old one stops working
agental.delete_webhook(hook.id)
```

`events` takes the kinds of event, such as `sandbox.started`, `sandbox.stopped` and `sandbox.error`. `sandbox.auto_stop_set` is a running sandbox's stop moved: its `data` has `autoStopAt`, `previousAutoStopAt`, and `by`, `account` or `sandbox`. A group by its name and `.*`, such as `limits.*` or `sandbox.*`, takes every kind of the group and any added to it later; a `*` anywhere else is refused. The `limits.*` events are your organization's, about no sandbox: `limits.burst_started` and `limits.burst_ended` (a stretch past the free starts, with what it cost), `limits.refused` (starts refused, at most one a minute for each reason), `limits.running_count_reached`, `limits.budget_threshold` (burst fees past 80% of the month's budget) and `limits.budget_reached` (the budget refused a start). Money is in micros of a dollar, memory in MB.

Check each post your server receives:

```python
from agental import verify_webhook

genuine = verify_webhook(raw_body, request.headers.get("x-agental-signature"), signing_secret)
```

Pass the body exactly as it arrived, before any JSON parsing.

## API keys

A key does what it was made to do and nothing else: a preset, or the actions it may do named one by one. It can be limited to some sandboxes and templates, to a date, and to the addresses it is used from.

```python
from datetime import datetime, timedelta, timezone

key = agental.api_keys.create(
    "ci-github",
    # Use sandboxes, make, fork and resume them, and delete the ones it made.
    preset="ci",
    # These templates and the sandboxes on them.
    template_ids=["tpl_coding_agent"],
    # Refused from anywhere else.
    allow_from=["203.0.113.0/24", "2001:db8::/48"],
    # Optional: when it stops working.
    expires_at=datetime.now(timezone.utc) + timedelta(days=30),
)
key.secret  # given this once

agental.api_keys.list()  # never with their secrets
agental.api_keys.get(key.id)  # with when and from where it was last used
agental.api_keys.set_allow_from(key.id, [])  # anywhere: the one thing that changes after it is made
agental.api_keys.usage(key.id)  # what the sandboxes it made ran, at list price
agental.api_keys.delete(key.id)
```

- The presets are `read-only`, `full-sandbox`, `ci` and `admin`. Give `preset` or `actions`, one of them: anything else raises a `ValueError` before it is sent. `actions` takes names such as `sandbox.read`, `exec` and `email.send` (the type `ApiKeyAction` lists them all), or `"*"` for ordinary actions. Only a signed-in owner can issue `sandbox.delegate`.
- `sandbox.auto-stop` reads and moves when a running sandbox's time limit runs out. It is in the `full-sandbox` and `ci` presets, but not in a key made with one before it was added: a preset is written out into a key's actions when the key is made.
- A key always reaches the sandboxes it makes. One limited to several templates, none of them your default, has to name a template when it makes a sandbox, or it is refused with `template_required`.
- A key used to make another makes only a weaker one: no action, sandbox or template it lacks, no later expiry, and addresses inside its own. A stronger one is refused with `key_exceeds_caller`.
- A key is refused with `key_action_forbidden` for what it was not made to do, `key_address_forbidden` from an address not on its list, and `key_expired` once it has expired.

`allow_from` is for keys used outside agental, such as from CI or your own servers. Inside a sandbox, use `SandboxSelf` with the run identity. Never put an Agental account key there. On a network with IPv6 the API sees your IPv6 address, so a list of IPv4 addresses alone refuses you there.

## Options

```python
Agental(
    api_key="...",                  # default: AGENTAL_API_KEY, then the agental command's sign-in
    base_url="https://agental.io",  # default: AGENTAL_API_URL, then this
    bucket_gateway_origin="https://s3.agental.io",  # trusted HTTPS origin for Guild file transfers
    max_retries=3,                  # how many times a request that is safe to send again is sent again
    retry_delay=1.0,                # seconds between those tries, at the least
    poll_interval=2.0,              # seconds between looks at what is waited for: a start, a command
    http_client=my_httpx_client,    # an httpx.Client, or httpx.AsyncClient for AsyncAgental; you close it
)
```

Outside a sandbox, with no key given and none in `AGENTAL_API_KEY`, the client uses the key the agental command saved when you signed in on this computer with `npx agental@latest`, in `~/.config/agental/credentials.json` (or under `XDG_CONFIG_HOME`), for the API it signed in to. Every request says it comes from `agental-python/` and the SDK's version, which is `agental.__version__`.

The full API is OpenAPI 3.1 at `https://agental.io/openapi.json`.
