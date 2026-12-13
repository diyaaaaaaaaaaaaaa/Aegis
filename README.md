# Aegis

Aegis is a safety-constrained red–blue security tool for AWS, built as a college project.
It finds attack paths in an AWS account, proves them in a separate replica, detects
the proofs, and verifies fixes, with a person reviewing every step that changes anything.

Site: https://diyaaaaaaaaaaaaaa.github.io/Aegis/

## Where the results come from

Every result shown on the site comes from a **local emulated AWS environment (Moto 5.2.5)**
running on our own machine. **Runs on real AWS are pending**: our AWS account is still
being verified by AWS. All attack paths are therefore shown as **Inferred**. Results from
the emulated environment never raise a path to Checked or Proven.

## The loop

```mermaid
flowchart LR
    D[Discover<br/>read-only snapshot] --> P[Attack paths<br/>search, score, rank]
    P --> PL[Proof plans<br/>every call checked by OPA]
    PL --> PR[Prove in the replica<br/>undo + read back]
    PR --> DE[Detect<br/>rules over recorded events]
    DE --> F[Fix<br/>drafted as an OpenTofu switch]
    F -->|person reviews and applies:<br/>replica first, then lab| V[Verify<br/>re-proof refused, path gone]
    V -.->|next session| D
```

| Step | What happens | Command |
|---|---|---|
| Discover | Reads 7 services through a guard that allows 37 listed read calls only, and saves a snapshot | `discover --target <t>` |
| Attack paths | Builds a graph of who can do what, searches for paths to admin rights and secrets, then scores them (CVSS v4.0 per step, SSVC decision per path) | `paths <run>` |
| Proof plans | Turns each path into exact API calls plus how to undo each one; OPA allows or denies every call | `prove-plan <run>` |
| Fidelity | Checks that the replica has the same paths as the lab | `fidelity <lab-run> <replica-run>` |
| Prove | Runs one allowed plan in the replica as the path's start user, undoes it, and reads back to confirm | `prove <replica-run> --path N` |
| Detect | Converts the replica's request recording into minimal events, then runs the detection rules and measures time to detect | `events`, `detect` |
| Fix | Writes a fix switch for OpenTofu; a person runs `tofu plan`, reviews it and applies it | `fix-draft` |
| Verify | Replica: the re-proof must be refused by a permission-checked call. Lab: the path must be gone after re-discovery | `fix-verify` |
| Clean up | Resets the fix switches; after `tofu destroy`, checks nothing of the lab is left | `fix-reset`, `leftovers` |

All commands run as `python -m aegis <command>` in `backend/`. `--help` lists them all.

## Architecture

```mermaid
flowchart TB
    subgraph you["Project lead (own terminal)"]
        TOFU[OpenTofu<br/>apply / destroy / fix apply]
    end

    subgraph envs["AWS environments"]
        LAB[(Lab<br/>weak on purpose)]
        REP[(Replica<br/>separate account)]
    end

    subgraph backend["backend/aegis (Python)"]
        GUARD[aws/guard<br/>read-only allow-list<br/>inside botocore]
        DISC[discovery<br/>snapshot]
        GRAPH[graph + paths<br/>search, CVSS, SSVC]
        SAFE[safety<br/>plans, kill switch]
        EXEC[proofs/executor<br/>journal, restore, read-back]
        BLUE[blue<br/>events, rules, watcher]
        FIX[cli_fixes<br/>draft, verify, reset]
        LEDGER[evidence/ledger<br/>hash chain + HMAC]
        EXPORT[dashboard_export<br/>privacy + wording scans]
    end

    OPA{{OPA policy<br/>policy/aegis/safety.rego}}
    UI[dashboard<br/>React + Vite]
    SITE[GitHub Pages<br/>showcase data]

    TOFU --> LAB
    TOFU --> REP
    DISC --> GUARD --> LAB
    GUARD --> REP
    DISC --> GRAPH --> SAFE
    SAFE <--> OPA
    DISC <--> OPA
    SAFE --> EXEC --> REP
    REP -->|request recording| BLUE
    GRAPH --> FIX -->|fixes.auto.tfvars.json| TOFU
    DISC & SAFE & EXEC & BLUE & FIX --> LEDGER
    GRAPH & EXEC & BLUE & LEDGER --> EXPORT --> UI --> SITE
```

| Folder | Contents |
|---|---|
| `backend/aegis/aws` | Target registry, the read-only guard, sessions, and the generated account-setup policies |
| `backend/aegis/discovery` | Collectors, snapshot schema, run retention and protection, secret fingerprints (never values) |
| `backend/aegis/graph`, `paths` | Snapshot → graph, path search, CVSS steps, SSVC, logical IDs that match across lab and replica |
| `backend/aegis/safety` | Proof plans, actions and their undo steps, the kill switch, the OPA client |
| `backend/aegis/checks` | Checks for the real account: account and role checks, the IAM policy simulator (the Checked tier), the key gate |
| `backend/aegis/proofs` | The executor: journal, pre-state capture, restore, recovery, which calls the replica checks accurately |
| `backend/aegis/blue` | Recorder events, detection rules, live watcher, metrics |
| `backend/aegis/evidence` | The append-only signed ledger |
| `policy/` | OPA policy and tests, targets, fix catalog, detection rules |
| `lab/` | OpenTofu modules (IAM paths, leaked key, storage, network, compute, secrets, logging) and the lab, replica and real environments |
| `dashboard/` | The React dashboard, its phrase and contrast checks |
| `showcase/data/` | The exported data the site shows (scanned by `backend/tests/test_showcase.py`) |

## Safety design

```mermaid
sequenceDiagram
    autonumber
    participant P as Person
    participant A as Aegis
    participant O as OPA
    participant J as Journal
    participant R as Replica
    participant L as Ledger

    P->>A: prove REPLICA_RUN --path N
    A->>A: preflight: recover an unfinished journal,<br/>refuse a dirty replica
    A->>O: every planned call: target kind, account,<br/>kill switch, action
    O-->>A: allow / deny (any deny: nothing runs)
    A->>R: read the state the plan touches
    A->>J: save pre-state
    loop each allowed step
        A->>J: intent
        A->>R: call as the start user<br/>(permission checks on only where accurate)
        A->>J: done
    end
    A->>R: undo in reverse order
    A->>R: read back and compare with pre-state
    alt matches
        A->>J: finish
    else differs
        A->>A: mark the replica dirty: nothing runs until rebuilt
    end
    A->>L: proof_run entry (no credentials, no response bodies)
```

- **Read-only discovery.** The guard blocks any call that isn't on its allow-list inside
  botocore, before a request is built, and only lets requests through to the target's
  own endpoint.
- **Replica only.** Proofs run only in a target registered as a replica. The lab is never
  written to by Aegis.
- **People decide.** Aegis never applies OpenTofu. Builds, destroys, proofs and fixes are
  run by a person after review.
- **Evidence.** Every gate decision, proof, detection and fix step is a ledger entry,
  chained by hashes and signed with HMAC-SHA256. `verify-ledger` checks the chain.
- **Privacy.** Snapshots never hold secret values, only keyed fingerprints. Ledger entries
  hold no values, contents or fingerprints. Everything the site shows is scanned for IP
  addresses, access key IDs and fingerprints first. Request recordings are reduced to
  who, what, which resource and when, and the raw recording is deleted.
- **Honest evidence tiers.** Inferred (from configuration) → Checked (confirmed by AWS's
  own policy simulator) → Proven (demonstrated in a real replica).

## Data flow and privacy

```mermaid
flowchart LR
    AWS[(Target)] -->|37 read calls| SNAP[snapshot.json<br/>names, settings, fingerprints;<br/>no secret values]
    SNAP --> PATHS[paths.json]
    PATHS --> PLANS[plans.json]
    PLANS --> PROOFS[proofs.json<br/>steps and outcomes;<br/>no credentials]
    REC[raw recording<br/>deleted after conversion] --> EVENTS[events.json<br/>time, service, action,<br/>caller, resource]
    EVENTS --> ALERTS[alerts + metrics]
    PATHS & PLANS & PROOFS & ALERTS --> SCAN{export scans<br/>IPs, key IDs,<br/>fingerprints, wording}
    SCAN -->|pass| DATA[dashboard data]
    SCAN -->|any hit| STOP[nothing written]
```

Run folders, the ledger, keys, recordings and OpenTofu state are git-ignored and stay
on the machine that made them.

## Running it

Requirements: Python 3.14, Node 26, OpenTofu 1.13, OPA, and Moto 5.2.5 (installed in
`lab/.venv`; see `lab/README.md`).

```powershell
# window 1: the emulated lab
lab\.venv\Scripts\moto_server -H 127.0.0.1 -p 5000
# window 2: build it (state is encrypted; the passphrase is typed at a hidden prompt)
cd lab\envs\emulator; tofu init; tofu apply
..\..\.venv\Scripts\python ..\..\tests\check_lab.py
# window 3: discover -> paths -> plans -> ledger -> export -> dashboard
.\tools\demo.ps1
```

The replica (a second Moto server on port 5001), proofs, detection and the fix loop are
described in [lab/README.md](lab/README.md). Destroy the labs at the end of every session
and run `check_lab.py --empty` (emulator) or `python -m aegis leftovers --target <t>`
(any target).

## Checks

CI runs on every push: backend tests and ruff, OPA policy tests (100% coverage), OpenTofu
validation of every environment, and the dashboard's typecheck, build, phrase and contrast
checks. A separate workflow publishes the site from `showcase/data/`.

## Built with

Python (boto3, Moto), Open Policy Agent, OpenTofu, Neo4j (optional graph history),
React and Vite, with fonts self-hosted from Fontsource. Dependencies are pinned, and every
one was at least two weeks old when installed.
