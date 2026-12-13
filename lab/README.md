# Aegis lab

The lab is a deliberately vulnerable AWS environment, defined in OpenTofu.
`modules/` holds the shared building blocks; `envs/<target>/` holds one folder
per target. Only `envs/emulator` (the local Moto emulator) exists so far.

## What's inside
- 9 IAM privilege-escalation paths ("Balanced 9"), each with a starting user.
- Misconfigurations: a bucket readable by anyone **from our IP only**, a
  security group open on all ports **from our IP only**, a weak CloudTrail trail.
- Secrets in 4 places: a Lambda environment variable, EC2 user data, a
  plain-text SSM parameter and a script in the bucket. All are **fake**
  random values generated at deploy time, except one:
- **One real key, lab only:** the script in the bucket also holds an access
  key for `aegis-lab-leaked-user`. That user can only read the db_password
  parameter, only from our IP, and is destroyed with the lab. In real AWS it
  is planted only after the milestone 5 gate passes.

## The state passphrase (read this first)
State and plan files are **encrypted** and OpenTofu refuses to write them
unencrypted, because they hold the lab's secrets.

- The passphrase must be **at least 16 characters**.
- **Keep it in a password manager.** If it is lost, OpenTofu can't read the
  state, so it can't cleanly destroy the lab. In the emulator you can recover
  by restarting Moto; in real AWS you'd have to find and delete every lab
  resource by hand.
- Never put it in a file, in chat, or in a commit. Set it only in your own
  PowerShell window, which keeps it in memory for that window only:

```powershell
$p = Read-Host "State passphrase" -AsSecureString
$env:TF_VAR_state_passphrase = [System.Net.NetworkCredential]::new("", $p).Password
Remove-Variable p
```

GitHub's `lab-checks` workflow doesn't need the passphrase: `tofu init
-backend=false` and `tofu validate` never read state.

## Running the emulator lab
In one window, start Moto (it listens on 127.0.0.1 only):

```powershell
$env:MOTO_IAM_LOAD_MANAGED_POLICIES = "true"   # Moto needs AWS managed policies
lab\.venv\Scripts\moto_server -H 127.0.0.1 -p 5000
```

In a second window, set the passphrase (above), then:

```powershell
cd lab\envs\emulator
tofu init
tofu apply
..\..\.venv\Scripts\python ..\..\tests\check_lab.py
```

Moto keeps everything in memory. If Moto stops while the lab is applied, the
state lists resources that no longer exist: restart Moto, run `tofu apply`
again, then destroy.

## The replica (milestone 6, decisions R6-1, R7-1)
A second Moto server plays the replica: its own account (111122223333, AWS's
documentation example ID) on port 5001, with activity recording to a
git-ignored file. Start it in its own window, from the repo root:

```powershell
$env:MOTO_IAM_LOAD_MANAGED_POLICIES = "true"
$env:MOTO_ACCOUNT_ID = "111122223333"
New-Item -ItemType Directory -Force backend\.local\recordings | Out-Null
$env:MOTO_RECORDER_FILEPATH = "$PWD\backend\.local\recordings\moto_recording.jsonl"
lab\.venv\Scripts\moto_server -H 127.0.0.1 -p 5001
```

Recording stays off until Aegis starts it (`python -m aegis recording start`).
Apply the replica like the lab, in `lab\envs\replica-emulator`, and check it
with `..\..\.venv\Scripts\python ..\..\tests\check_lab.py --replica`.
The replica alone gets proof keys (one per starting user); the lab never does.

## Fix switches (decision R7-4)
`python -m aegis fix-draft ...` writes `fixes.auto.tfvars.json` (git-ignored)
in an env folder; `tofu plan` then shows exactly what the fix changes. Review
it before `tofu apply`. Check the result with `check_lab.py --fixes=<ids>`.
At the end of every session run `python -m aegis fix-reset --env lab` and
`--env replica`, so the next session starts from the known lab.

## Destroying it
```powershell
tofu destroy
..\..\.venv\Scripts\python ..\..\tests\check_lab.py --empty
```

Every `check_lab.py` run ends with a `FAILED:` line per failed check and writes
all results to `lab/tests/results/` (git-ignored), so a failure can be looked
up after the terminal is closed.

**Known Moto gap:** Moto 5.2.5 ignores deleting a CloudTrail trail by its ARN,
which is how OpenTofu deletes it, so the trail survives `tofu destroy` (real
AWS accepts the ARN). `--empty` then reports `8/9` with
`FAILED: cleanup: no trails left (known emulator gap moto-delete-trail-by-arn)`.
The check still fails on purpose. Delete the trail by name inside Moto, then
rerun the check (use `--replica` and port 5001 for the replica):
```powershell
..\..\.venv\Scripts\python -c "import boto3; boto3.client('cloudtrail', region_name='ap-south-1', endpoint_url='http://127.0.0.1:5000', aws_access_key_id='test', aws_secret_access_key='test').delete_trail(Name='aegis-lab-trail')"
..\..\.venv\Scripts\python ..\..\tests\check_lab.py --empty
```
This note applies to the emulator only: `check_lab.py` talks to 127.0.0.1 and
never to real AWS.

**Any target, real AWS included:** from `backend`, run
`.venv\Scripts\python -m aegis leftovers --target <name>` after the destroy. It
discovers the target read-only (same safety policy, account check and ledger
as `discover`) and checks the same nine categories plus instance profiles and
security groups. A leftover trail always fails it, and so does a service it
could not read fully. Results go to `runs/<id>/leftovers.json`.

## Python dependencies
`lab/requirements.txt` is frozen. Every package must be at least 2 weeks old:
install with `pip install --uploaded-prior-to <today minus 14 days>`.
