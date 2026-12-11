---
title: Running a command
---

# Running a command

The binary is the service and its commands. A command runs as the service - its image, configuration, store,
KEK rights and identity - as a job, never in a shell.

## The commands

```
tresor-server [rewrap | refs | mac | reseal] [flags] [-config <file>]
```

| Command | Does |
| --- | --- |
| (none) | serves |
| `rewrap` | wraps every data key under the KEK's current version, and off a `keys.previous` KEK ([The KEK](kek.md)) |
| `rewrap -tag-untagged` | once, at the upgrade to authenticated data keys: tags the data keys that have none ([Upgrading](upgrading.md)) |
| `refs` | lists the stored references the configuration would not admit; `-resolve` reads each one too ([Operations](../operations.md#checking-references)) |
| `mac` | SQL stores: gives every row with no MAC, or a stale one, a MAC - once, for a database from before 0.2 ([Upgrading](upgrading.md)) |
| `reseal` | moves every row to the active data key; `-rotate` makes a new active one first; `-retire` then deletes the data keys nothing uses ([Data keys](data-keys.md)) |
| `seed` | writes seeded secrets through the service's API, as a client ([below](#seed)) |

- The configuration comes from `-config <file>`, then `TRESOR_CONFIG`, then the `TRESOR_*` variables, as the
  service's ([Configuration](../configuration.md)). The command comes first: `tresor-server -config x rewrap` is a
  usage error.
- **The service's own version.** `rewrap`, `mac` and `reseal` open the store as the service does: a newer binary
  would migrate the database. `refs` never migrates: an older or newer schema is refused.
- **Beside a serving replica**: every change is compare-and-set. On SQLite, stop the service first: `mac` and
  `reseal` need the database's lease (and refuse while a replica holds it); `refs` takes none, but on a cluster
  its volume is the serving pod's.
- **The log**: names and counts, never a value. `refs` prints its findings on stdout.

| Exit | |
| --- | --- |
| `0` | done; for `refs`, nothing to report |
| `1` | an error: the log says what (a row or data key named, the store or the KEK unreachable) |
| `2` | a usage error: an unknown command or flag |
| `3` | `refs`: findings |

## `seed`

Secrets seeded at a deploy (spec 044). Unlike the others, `seed` is a client of the service's API: it holds no
KEK, opens no store and reads no configuration. It runs with an administrator of every secret's token, and every
write passes the policy and the audit as that identity.

```
tresor-server seed [flags]
```

| Flag | |
| --- | --- |
| `-url` | the service's URL, with its base path |
| `-token-file` | a bearer token, read at each request (a projected token is renewed on disk) |
| `-file` | the seed file: `secrets: [{name, type, provider, scope, params, comment, handoff, types, redactKeys, grants}]` |
| `-handoffs` | `kubernetes`: Secrets of `-namespace` (the pod's own), through the Kubernetes API; a directory: `<dir>/<handoff>/<key>`, a file per key (a mounted Secret's layout) |
| `-delete-handoffs` | drop each hand-off once its secret exists |
| `-ca-file` | certificates trusted for the service, besides the system's |
| `-wait` | how long the service may take to answer at the start (`5m`) |

For each secret, in order: the hand-off read (absent: skipped); `PUT` with `If-None-Match: *` (`412`: it exists,
left as it is); its `seed:` grants made what the file lists; the hand-off dropped with `-delete-handoffs`. A failed
secret does not stop the others; the run then exits `1`, naming each.

- **Kubernetes**: the chart's `seed` values ([Kubernetes](../kubernetes.md#seeded-secrets)).
- **Docker, a VM**: by hand, with an administrator's token from your identity provider, the hand-offs as files:

  ```sh
  tresor-server seed -url https://tresor.example.com -token-file ./admin.token -file seed.yaml -handoffs ./handoffs -delete-handoffs
  ```

## Kubernetes (the chart)

The chart makes a suspended CronJob per command, with the service's image, ServiceAccount, configuration,
volumes and environment ([Kubernetes](../kubernetes.md#the-commands-as-jobs)). `<fullname>` is the one the
chart's NOTES print.

| CronJob | Runs |
| --- | --- |
| `<fullname>-reseal` | `reseal -retire` |
| `<fullname>-reseal-rotate` | `reseal -rotate -retire` |
| `<fullname>-rewrap` | `rewrap` |
| `<fullname>-refs` | `refs -resolve` |
| `<fullname>-mac` | `mac` (SQL stores only) |

```sh
kubectl -n tresor create job --from=cronjob/<fullname>-reseal reseal-$(date +%Y%m%d%H%M)
kubectl -n tresor logs -f job/reseal-…
kubectl -n tresor get job reseal-…                     # Complete, or Failed
kubectl -n tresor get pods -l job-name=reseal-… \
  -o jsonpath='{.items[0].status.containerStatuses[0].state.terminated.exitCode}'
```

- A job is not retried (`backoffLimit: 0`), ends at `maintenance.activeDeadlineSeconds` (an hour), and is kept a
  week.
- `rewrap -tag-untagged` and `refs` without `-resolve` have no CronJob. To run one, render a job from the nearest
  CronJob, change its `args`, and create it - a manual step:

  ```sh
  kubectl -n tresor create job --from=cronjob/<fullname>-rewrap tag-untagged --dry-run=client -o yaml > job.yaml
  # args: ["rewrap", "-tag-untagged", "-config", "/etc/tresor/server.yaml"]
  kubectl -n tresor create -f job.yaml
  ```

### SQLite

SQLite on a cluster is not recommended. Its volume is ReadWriteOnce and the serving pod's, and `mac` and
`reseal` need its lease: every command needs the service scaled to 0 first, and no schedule runs.

```sh
kubectl -n tresor scale deploy/<fullname> --replicas=0
kubectl -n tresor create job --from=cronjob/<fullname>-reseal reseal-$(date +%Y%m%d%H%M)
kubectl -n tresor logs -f job/reseal-…
kubectl -n tresor scale deploy/<fullname> --replicas=1
```

The service is down meanwhile. A command started with the service up stops with "the SQLite database is held by
a serving replica".

### `kubectl exec`: a fallback

`refs` takes no lease and writes nothing: it can run beside a serving replica.

```sh
kubectl -n tresor exec deploy/<fullname> -- /tresor-server refs -config /etc/tresor/server.yaml
```

A fallback only: `pods/exec` is a broader right than a job's (the pod's files), and the job platforms have no
exec.

## Azure Container Apps (the recipe)

The recipe makes a manual job per command, with the app's image, managed identity and settings
([Azure Container Apps](../azure-container-apps.md#the-commands-as-jobs)):

| Job | Runs |
| --- | --- |
| `<prefix>-reseal` | `reseal -retire` |
| `<prefix>-reseal-rotate` | `reseal -rotate -retire` |
| `<prefix>-rewrap` | `rewrap` |
| `<prefix>-refs` | `refs -resolve` |
| `<prefix>-mac` | `mac` |

```sh
az containerapp job start -g <rg> -n <prefix>-reseal
az containerapp job execution list -g <rg> -n <prefix>-reseal -o table   # Succeeded, or Failed
```

- The logs go to the environment's Log Analytics.
- Start a job with no arguments of your own: a start's arguments replace the container's template, its settings
  with it.
- No retry, an hour's timeout.
- `rewrap -tag-untagged` and `refs` without `-resolve` have no job: not supported by the recipe.

## Cloud Run (the GCP recipe)

The recipe makes a job per command, with the service's image, account, settings and egress (spec 020):
`<prefix>-reseal` (`reseal -retire`), `-reseal-rotate`, `-rewrap`, `-refs` (`refs -resolve`), `-mac`.

```sh
gcloud run jobs execute tresor-reseal --region europe-west1 --wait
gcloud run jobs executions list --job tresor-reseal --region europe-west1
```

Their logs go to Cloud Logging. No retry, an hour's timeout.

## ECS (the AWS recipe)

One task definition, `<prefix>-command`, with the service's image, role, settings and network; the command is
given at the run:

```sh
aws ecs run-task --region <region> --cluster tresor --launch-type FARGATE --task-definition tresor-command \
  --network-configuration "awsvpcConfiguration={subnets=[<private subnets>],securityGroups=[<task security group>],assignPublicIp=DISABLED}" \
  --overrides '{"containerOverrides":[{"name":"tresor","command":["reseal","-retire"]}]}'
```

The recipe's outputs name the subnets and the security group. Its log goes to CloudWatch Logs, `/ecs/<prefix>`.

## Docker

The service's image, tag and settings: the same environment, the same mounted configuration and volumes, the same
identity.

```sh
docker run --rm --env-file <the service's env file> ghcr.io/hugr-lab/tresor-server:<the service's tag> reseal -retire
docker run --rm -v <the configuration's dir>:/etc/tresor:ro -v <the data volume>:<its path> \
  ghcr.io/hugr-lab/tresor-server:<the service's tag> refs -resolve -config /etc/tresor/server.yaml
```

On SQLite, stop the service's container first for `rewrap`, `mac` and `reseal` (`mac` and `reseal` refuse
otherwise).

## A VM

The binary, as the service's user, with its configuration file and its environment (a local KEK's variable, a
password's) - `sudo -u` alone drops the environment; take the service's own env file:

```sh
sudo -u <the service's user> env $(cat /etc/tresor/env) tresor-server reseal -retire -config /etc/tresor/server.yaml
```

On SQLite, stop the service first for `rewrap`, `mac` and `reseal`, and start it after.
