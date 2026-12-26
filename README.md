# PyFRC2G - Unified Firewall Rules to Graph Converter

Convert firewall rules into graphical flow diagrams, audit and compliance reports. Read the rules **live through
the API** or from a **backup / configuration file**, then get the flows as graphs, a risk score, the audit
findings, the changes since the last run and ready-to-send PDF / HTML / Excel / CSV reports.

| Firewall | Live (API) | Backup / configuration file |
|----------|:----------:|-----------------------------|
| **pfSense** | ✅ REST API package | `config.xml` |
| **OPNsense** | ✅ | `config.xml` |
| **nfSensei** | ✅ read-only API key | `running.yaml` of a backup (or the whole backup archive), JSON / YAML configuration |
| **FortiGate** | | configuration file (`.conf`) |
| **iptables** | | `iptables-save -c` |
| **nftables** | | `nft -j list ruleset` |
| **Stormshield** (experimental) | | `ConfigFiles` archive (`.zip` / `.tar.gz`) |

The format of a file is detected automatically. In the web application, a firewall with an API is added once and
analysed on a schedule; a backup file is uploaded and kept as its own firewall.

![pfSense Example](./img/convert-rules-to-graph.png)
![OPNSense Example](./img/opnsense.png)

## 🖼️ Overview

| Dashboard: score per firewall, environments | Firewall page: score over time, findings, rules |
|:---:|:---:|
| [![Dashboard](./img/web-dashboard.png)](./img/web-dashboard.png) | [![Firewall overview](./img/web-firewall-overview.png)](./img/web-firewall-overview.png) |
| **Audit findings and accepted risks** | **Accepted risks: approval, renewal, expiry** |
| [![Audit and accepted risks](./img/web-audit-accepted.png)](./img/web-audit-accepted.png) | [![Accepted risks](./img/web-accepted-risks.png)](./img/web-accepted-risks.png) |
| **Flow graph (zones)** | **Zone matrix with the trust level of each zone** |
| [![Graphs](./img/web-graphs.png)](./img/web-graphs.png) | [![Zone matrix](./img/web-zone-matrix.png)](./img/web-zone-matrix.png) |
| **Compare two analyses or two firewalls** | **Global search** |
| [![Compare](./img/web-compare.png)](./img/web-compare.png) | [![Search](./img/web-search.png)](./img/web-search.png) |
| **Remediation follow-up** | **Compliance: manual controls attested, history, PDF report** |
| [![Remediation](./img/web-remediation.png)](./img/web-remediation.png) | [![Compliance](./img/web-compliance.png)](./img/web-compliance.png) |
| **Trust zones: a level per zone, set before the analysis** | **Simulation: a DMZ to LAN rule is HIGH** |
| [![Trust zones](./img/web-trust-zones.png)](./img/web-trust-zones.png) | [![Rule simulation with trust zones](./img/web-trust-simulate.png)](./img/web-trust-simulate.png) |
| **Change review: validate or reject rule changes** | **Executive report: one page for managers** |
| [![Change review](./img/web-change-review.png)](./img/web-change-review.png) | [![Executive report](./img/web-executive.png)](./img/web-executive.png) |
| **Cleanup plan: expired temporary rules, broad rules** | **History of the accepted-risk decisions** |
| [![Cleanup plan](./img/web-cleanup.png)](./img/web-cleanup.png) | [![History](./img/web-accepted-history.png)](./img/web-accepted-history.png) |
| **Compliance frameworks: packs, import / export, scope** | **Guided editor of a framework** |
| [![Frameworks](./img/web-compliance-frameworks.png)](./img/web-compliance-frameworks.png) | [![Editor](./img/web-compliance-editor.png)](./img/web-compliance-editor.png) |
| **Rule detail panel: history, findings, traffic, notes** | **Tables: sort, columns, CSV, pages** |
| [![Rule detail](./img/web-rule-detail.png)](./img/web-rule-detail.png) | [![Tables](./img/web-tables.png)](./img/web-tables.png) |
| **Accept the current state as a baseline** | **Suppression rule with a preview** |
| [![Baseline](./img/web-baseline.png)](./img/web-baseline.png) | [![Suppression rule](./img/web-suppression.png)](./img/web-suppression.png) |
| **Policy library** | **Objects to tidy in the cleanup plan** |
| [![Policy library](./img/web-policy-library.png)](./img/web-policy-library.png) | [![Objects](./img/web-cleanup-objects.png)](./img/web-cleanup-objects.png) |
| **Inbox** | **Getting started and Needs attention** |
| [![Inbox](./img/web-inbox.png)](./img/web-inbox.png) | [![Getting started](./img/web-getting-started.png)](./img/web-getting-started.png) |
| **Periodic reviews: owner, due date, reminders** | **Simulation of a change file: before and after** |
| [![Periodic reviews](./img/web-periodic-reviews.png)](./img/web-periodic-reviews.png) | [![Simulation of several changes](./img/web-simulate-changes.png)](./img/web-simulate-changes.png) |
| **Audit: NAT / filter consistency, target zone policy** | **Target zone policy (Settings)** |
| [![Audit with NAT and zone policy](./img/web-audit-nat.png)](./img/web-audit-nat.png) | [![Zone policy](./img/web-zone-policy.png)](./img/web-zone-policy.png) |
| **Dashboard per role, customizable** | **Reports and files: SARIF and OSCAL** |
| [![Customize the dashboard](./img/web-dashboard-customize.png)](./img/web-dashboard-customize.png) | [![Reports and files](./img/web-reports-files.png)](./img/web-reports-files.png) |
| **Accounts and account review** | **Interactive HTML report** |
| [![Users](./img/web-users-review.png)](./img/web-users-review.png) | [![HTML report](./img/html-report.png)](./img/html-report.png) |
| **Rule recertification** | **Recertification follow-up** |
| [![Recertification](./img/web-recertification.png)](./img/web-recertification.png) | [![Recertification follow-up](./img/web-recertification-followup.png)](./img/web-recertification-followup.png) |
| **Score targets** | **Signed audit log** |
| [![Score targets](./img/web-score-targets.png)](./img/web-score-targets.png) | [![Signed audit log](./img/web-signed-audit-log.png)](./img/web-signed-audit-log.png) |
| **Teams** | **Health** |
| [![Teams](./img/web-teams.png)](./img/web-teams.png) | [![Health](./img/web-health.png)](./img/web-health.png) |
| **Account preferences** | **Dark theme** |
| [![Account](./img/web-account.png)](./img/web-account.png) | [![Dark theme](./img/web-dashboard-dark.png)](./img/web-dashboard-dark.png) |

## 📦 Repository content

| Folder | Package | What it is |
|--------|---------|------------|
| [`engine/`](engine/) | `pyfrc2g` | The engine and the command line tool: parsers, audit, change report, compliance policy, risk score, zone matrix, graphs, PDF / HTML / Excel / CSV reports, CISO Assistant upload. **Everything you need without a web interface.** |
| [`web/`](web/) | `pyfrc2g-web` | The web application (Flask), which uses the engine: dashboard per environment, charts and graphs per firewall, API firewalls and uploaded files, four roles with per-firewall scopes, optional OpenID Connect sign-in and two-factor authentication, accepted risks with approval, renewal, history and expiry, baseline and suppression rules, policy library, rule history and detail, trust zones, compliance frameworks (packs, guided editor, attested manual controls, scope, history, PDF report), validation of the rule changes, temporary rules, remediation tracking, executive report, trends, rule review, cleanup plan, rule simulation, flow search, global search, compliance mapping, REST API and Prometheus metrics, alerts and scheduled reports by email, SIEM export, encrypted backups, data encrypted in SQLite. |

Full documentation: [`engine/README.md`](engine/README.md) and [`web/README.md`](web/README.md).
How the analysis works and how to read the results (risk score, findings, accepted risks, reports, CISO Assistant): [`HOW_IT_WORKS.md`](HOW_IT_WORKS.md) (also shown in the web application, page *How it works*).

## 🚀 Quick start

### Command line (engine)

```bash
git clone https://github.com/olivierb46/PyFRC2G.git
cd PyFRC2G/engine
pip install .                        # Graphviz must be installed on the system
pyfrc2g --backup config.xml          # a backup file: reports in results/<firewall>/
pyfrc2g                              # API mode (pfSense, OPNsense, nfSensei): firewalls set in .env / config.py
```

Without cloning: `pip install "pyfrc2g @ git+https://github.com/olivierb46/PyFRC2G.git#subdirectory=engine"`.
Docker image of the command line: see [`engine/Dockerfile`](engine/Dockerfile).

### Web application

```bash
git clone https://github.com/olivierb46/PyFRC2G.git
cd PyFRC2G/web
cp .env.example .env                 # set PYFRC2G_REDIS_PASSWORD; put the TLS certificate in nginx/certs/
docker compose up -d --build         # https://localhost/ (nginx and Redis start with it)
```

The web application runs with Docker only (prerequisites: a TLS certificate and a Redis password, see [`web/README.md`](web/README.md)); the engine and its command line also install with `pip` (above).
Then add an API firewall (Administration > API firewalls) or upload a backup file (Configuration files).

## 📄 License

MIT, see [LICENSE](LICENSE).
