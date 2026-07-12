# SOAR Service

A playbook engine that reacts to incidents with automated actions — **safe by
default**. Nothing touches the real world unless you explicitly turn it on.

## The safety model (read this)

Two gates, enforced centrally in `BaseAction`:

1. **Master switch** `SENTINEL_SOAR_ACTIONS_ENABLED` (default **false**). While
   off, *every* action is dry-run: it records what it *would* do to the audit
   trail and returns success, with zero side effects.
2. **Per-action flags** for destructive actions — `block_ip`, `run_query`,
   `create_case` each need their own `SENTINEL_ENABLE_*=true` in addition to the
   master switch.

So a fresh `docker compose up` runs playbooks end-to-end, you see the decisions
in `/audit`, and nothing is ever sent or blocked.

## Actions

| Action | Destructive | Integration |
|---|---|---|
| `notify_discord` / `notify_slack` | no | webhook |
| `notify_email` | no | SMTP |
| `shuffle_trigger` | no | Shuffle webhook |
| `block_ip` | **yes** | firewall abstraction (dry-run driver default) |
| `create_case` | **yes** | TheHive |
| `run_query` | **yes** | Velociraptor |

Every action is a class behind the `Action` Protocol — unit-testable in isolation,
and adding one is a new file + a registry line.

## Playbooks

Declarative YAML (`playbooks/default.yaml`): a `condition` on the incident and an
ordered list of `actions`.

```yaml
- id: PB002-contain-malicious-c2
  title: "Contain confirmed malicious C2"
  condition: {min_risk: 80, severity_in: [high, critical], tags_any: ["intel:malicious"]}
  actions:
    - {type: notify_discord}
    - {type: create_case}
    - {type: block_ip}
```

## Endpoints

```
GET  /api/v1/health          -> {status, playbooks, actions_enabled}
GET  /api/v1/playbooks
POST /api/v1/run  (Incident)  -> action results (shows dry-run decisions)
GET  /api/v1/audit            -> recent audit trail
GET  /api/v1/audit/{incident_id}
```

## Audit trail

Every action outcome (executed / dry_run / skipped / failed) is persisted to
Postgres (`action_audit`). SQLite in tests.

## Validate

```bash
pip install -e libs/sentinel_core -e "services/soar[dev]"
cd services/soar && pytest -q      # offline
ruff check src tests
```
