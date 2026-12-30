# Data retention and backup policy

## Scope and default retention

The tool stores one JSON history file per scanned domain in `./osint_history/`.
These files can reveal an organization's public asset inventory and must be treated as sensitive operational data.

- Default retention is 90 days; expired `*.json` history files are pruned after a successful history write.
- Set `OSINT_HISTORY_RETENTION_DAYS` to a positive number to change the period; set it to `0` to disable automatic pruning.
- Markdown, HTML, and JSON report exports outside the history directory are not automatically deleted. Operators must include them in their own retention and secure-deletion procedures.

## Backup

- Back up only when required by organizational recovery objectives.
- Store backups encrypted at rest, with access restricted to authorized security/compliance operators.
- Never commit scan output, history, API keys, or backups to source control.
- Apply the same retention and deletion schedule to backup copies.
- Test restoration periodically and document the owner and recovery procedure.

## Deployment and access boundaries

The dashboard is a single-operator local service bound to loopback, not a multi-user application. Do not expose it on a shared network. Before multi-user deployment, add a trusted identity provider, explicit viewer/operator/administrator permissions, per-user audit identity, secure sessions, and authorization review. The shared token is not a substitute for RBAC.
