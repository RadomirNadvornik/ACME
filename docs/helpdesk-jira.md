# The helpdesk: incidents in Jira (Settings → Helpdesk (Jira), 1.0.152)

acme raises what it sees wrong as tickets in **Jira Service Management** - Jira Cloud or Jira
Data Center / Server. A problem has **one ticket while it lasts**, is commented while it lasts
(as set) and is commented and moved to *Resolved* (as set) when it is over. Every part of it is
a setting, so the helpdesk is never flooded with false alarms.

**Nothing is sent until it is switched on**, and a new installation starts in the **trial**: the
turn runs as it would, the log says what it would raise, comment and close - and nothing goes to
Jira. Switched to *Live*, what the trial noted is raised for real.

The code: `acmelib/certs/helpdesk.py` (the work), `api_helpdesk.py` (the routes),
`helpdesk_cli.py` (the command line), `web/assets/helpdesk.js` / `.css` (the pane). Tests:
`test/test_helpdesk.py` with its own Jira (Cloud and Data Center shapes) and
`test/helpdesk_page.js` (Chromium).

## Where the problems come from

The same problems as the alerts by mail ([monitoring.md](monitoring.md), `alert_problems`):
what the nodes see (a node not heard from, the replication, the VIP address, the clocks, the
disks, the backups, the database, mail and SMS, updates, SELinux and the security check, steps to
do by hand) and what the certificates' module adds (`HOOKS['alerts']`: a certificate expired, a
renewal failing, a certificate ending that nothing renews, a deployment failing, a test failing,
the target agents). The helpdesk does not need the alert mails switched on - it asks itself, once
a minute, on the node that leads (the renewer's scan, `helpdesk.tick`).

Each problem falls in a **category** by its key:

| Category | Problems (keys) | Default |
|---|---|---|
| Certificate expired | `mod:cert-expired:`, `mod:cert-alt-expired:` | on, faults, at once, Highest |
| Renewal failed | `mod:cert-failed:`, `mod:cert-alt-failed:` | on, faults, after 240 min, High |
| Ending, not renewed by itself | `mod:cert-expiring:` | on, warnings too, at once, Medium |
| Deployment failed | `mod:cert-deploy:` | on, faults, after 120 min, High |
| A test fails | `mod:cert-test:` | **off**, after 180 min |
| Target agents | `mod:agent-…` | **off**, warnings too, after 120 min |
| acme's own certificates | `acme:`, `cert:` | on, warnings too, after 60 min, High |
| Nodes and the cluster | `node:`, `split:`, `vip:`, `repl`, `clash:`, `maint:`, `versions`, `time:`, `clock:` | on, faults, after 15 min, Highest |
| The database | `db:`, `dbguard:`, `key:`, `mod:dbagent:`, `mod:dbserver:` | on, faults, after 10 min, Highest |
| Backups | `backup:`, `rbackup:`, `rbverify:` | on, faults, after 60 min, High |
| Disks | `disk:` | on, faults, after 30 min, High |
| Security | `sec:`, `hisec`, `selinux:` | off |
| Updates | `upgrade:`, `osup:`, `reboot:` | off |
| Mail, SMS and logs | `mailq`, `sms:`, `ship:`, `snmp:` | off |
| Directories | `dir:` | off |
| Things to do by hand | `hand:` | off |
| Anything else | the rest | off |

A certificate's problem belongs to the certificate's team; a deployment's and a test's to their
certificate's; an agent's to its target's (for the routing below).

## Connection

| Setting | |
|---|---|
| Which Jira | **Cloud** (`https://firm.atlassian.net`) or **Data Center** (`https://jira.firm.cz[/jira]`, with its context path) |
| Signing in | *User and token* - `Authorization: Basic` with the account's e-mail and an API token (Cloud, made at id.atlassian.com → Security → API tokens) or a user and password (Data Center where basic sign-in is allowed); *Personal access token* - `Authorization: Bearer` (Data Center 8.14+, or an OAuth / service account token) |
| The token | kept **sealed** in the database (`helpdesk:config`, place `helpdesk:token`); never shown again, never in a log, an event or an answer of the API - the pages see `••••••••` |
| TLS | its certificate checked (off only for a test); a CA of your own (PEM) for Data Center behind the firm's CA; through the proxy of Settings → Proxy (off by default); a timeout |
| A ticket is | a **service desk request** (`POST /rest/servicedeskapi/request`: the service desk and its request type, *Load from Jira* reads both; raised on behalf of a customer, participants) or a **Jira issue** (`POST /rest/api/2/issue`: the project and the issue type, read from Jira) |
| Assignee, labels, components | on every ticket; the assignee an `accountId` on Cloud, a username on Data Center |
| A label of the problem | `acme-<12 hex>` (of the problem's key and the site tag) on each ticket - the dedupe below finds it |
| Set the priority | off where the request type's form or the screen has no priority |
| Other fields (JSON) | merged into each ticket's fields - `{"customfield_10010": {"id": "10200"}}`; *Show the fields of the request type* lists their ids and values |

*Try the connection* asks step by step: `GET /rest/api/2/serverInfo` (what Jira it is - and
whether it is the variant set), `GET /rest/api/2/myself` (who acme signs in as), the service desks
(and the request types of the one chosen) or the projects. Each step says what Jira answered: 401
the user or the token, 403 a missing permission (or the CAPTCHA of Data Center after wrong
passwords), 404 not there or not visible to the account.

A request type whose form has no priority, labels or components: the request is made again
without them, and they are put on the issue after it (`PUT /rest/api/2/issue/<key>`) where the
account may edit it.

## What is sent

Each category: **on or off**; the **level** - only faults, or warnings too; **lasts at least**
(minutes: counted from when acme first saw it - a renewal or a deployment is tried again by
itself, a server restarting fails its test for a moment); the **priority**; a comment every N
hours (0: as in Floods); **close when over**; its own labels.

**Never sent**: words - a problem whose key, title or text holds one of them is never raised (a
lab, a staging target). **Muted**: a problem muted on the Overview for a day or for good;
unmuted there or on *What is sent*.

## Routing

Rules looked at in order; the first that matches decides. A rule matches by **categories** (none:
any), **teams** (a team takes the teams below it), **level** and **words in it**; it either
**leaves the problem out** or sends it elsewhere - another service desk and request type (or
project and issue type), priority, assignee, labels, components. A problem no rule matches goes
as set in Connection.

## Floods

| Setting | Default | |
|---|---|---|
| Limits | 6 an hour, 30 a day | new tickets at most - the rest wait (faults first, then the oldest) and are raised when there is room, if they still last; comments and closing are not counted |
| A storm | more than 5 within 10 min | one ticket that lists them all (`acme-storm`), closed when every one of them is over - a network, a node, a CA down is one cause |
| Quiet hours | off (22-7) | no new ticket then - it waits; the whole weekend as set; faults may go through |
| Held in maintenance | on | while a node is in maintenance or upgraded (the alerts' quiet), nothing new is raised |
| While it lasts | a comment every 24 h | internal (or public) comments - "still there" |
| A ticket closed in Jira | left closed | closed by a person while the problem lasts: no comments, not raised again until it is over and back |
| Look for it first | on | before a new ticket, Jira is asked (JQL `labels = "acme-…" AND statusCategory != Done` - Cloud `/rest/api/3/search/jql`, Data Center `/rest/api/2/search`) for an open one with the problem's label - taken over, not raised twice (a state lost, a database put back) |
| When it is over | after 30 min, comment and move | not at once: a problem that comes and goes would close and open tickets all day; the transition by its name, the status it goes to or its number (`Resolve`), a resolution as set; or only a comment, or nothing |
| Back again | within 24 h | the same ticket, commented "it is back" and moved back (*Reopen*) as set - not a new one |

Jira refusing or out of reach: the turn stops, the log and the pane say it, an event `helpdesk`
(warn) the first time and every sixth; Jira is not asked again for 5 minutes, doubling to an hour
(or as its `Retry-After` says for 429).

## Texts (1.0.154)

**Language**: Czech, English, the alerts' - or **both** in one ticket (the description in Czech,
a line `----`, then in English; the summary in Czech, or "Czech / English" as set). Each language
has its own **summary** and **description** (`summary`, `description` - English;
`summary_cs`, `description_cs` - Czech), with what is between braces put in, in that language
(acme's own words go through the pages' translation; a problem's title too, where it has one).
Comments ("still there", "it is back", "it is over") are in the ticket's language(s).

**Form**: plain text, or **Jira wiki markup** - `h4.` headings, the facts and the details as
`||label|value|` tables, the last job as `{noformat}`. The preview shows it as Jira shows it, or
as sent.

| Put in | |
|---|---|
| `{title}` `{said}` | the problem in one line, what acme says of it |
| `{howto}` | what to do - a hint of its kind (renew now, look at the last job, check the target's address and sign-in, free space…) |
| `{facts}` | the category, level, node, team, since, how long, the site, acme's version and the problem's key |
| `{details}` | what acme knows of it: the certificate (names, source, validation, key, state, valid until and days left, renews itself, version, serial, the last error, failed in a row, its deployments); for a deployment the target (kind, where - host, address, URL, never a password - its team), the version on it of the current one, last tried, last deployed, tried again; for a test its kind, where, result, what it said, last run, last worked |
| `{steps}` | the steps of the last job (`steps_lines`, 40; the debug lines only as set) |
| `{link}` `{url}` | *Open in acme:* and the address, the address only |
| `{category}` `{level}` `{node}` `{team}` `{since}` `{duration}` `{site}` `{version}` `{key}` `{route}` | each alone |

A new installation's description is `{said}` `{howto}` `{facts}` `{details}` `{steps}` `{link}`;
*Start from* puts one of three in the language shown: **Detailed**, **Short** (the problem and
the link), **For the helpdesk** (what to do first, the facts after). A summary is cut at 250
characters (the counter says it), a description at 30 000.

**The whole log as an attachment** (`attach_log`, on): each new ticket gets a text file
`acme-<problem>-<time>.log` - the ticket's text, then every step of the problem's last jobs (up to
three: the deployment's, the certificate's renewals, a test's certificate), with the debug lines
only when `attach_debug` is on; for a problem of the nodes (no job) the warnings and faults of
the last 24 hours (of its node). At most `attach_max_kb` (512) kB. With `attach_comments` a fresh
log goes with each "still there" too. A request's file goes through its service desk
(`attachTemporaryFile`, then the request's attachment, not public unless comments are), else -
or where that is refused - on the issue (`POST /rest/api/2/issue/<key>/attachments`,
`X-Atlassian-Token: no-check`). A file that cannot be attached is said in the log; the ticket
stays.

**Never in a ticket or its file**: a password, a token (`Authorization: Bearer|Basic …` is
masked), a private key (left out), a database's password (`scrub_secret`).

A **site tag** goes into the problem's label - two installations raising into one Jira never
take each other's tickets. *A ticket as it would be* shows the ticket and its file of a problem
there is now (●) or an example of each kind (○, from this installation's own certificates,
deployments and tests where there are some), as set on the page - saved or not.

## Overview, log, test

The **Overview** lists every problem now with what it gets - its ticket, *waits N min*, held by
the limit or the quiet hours, not sent (its category off, only faults), muted, left out - and why;
Mute a day, for good, Unmute; Forget (acme forgets the ticket, Jira untouched). The tickets open,
*Run a turn now* and *Raise a test ticket* (a real ticket saying it is a test, whatever the trial
and the limits). The **Log** keeps the last 400 actions (`helpdesk:log`): raised, commented,
closed, back, found, left closed, errors and, in the trial, what it would do. Each ticket raised
is an event `helpdesk` too.

## The API and the command line

    GET  /api/helpdesk                       the settings (the token masked), what each problem
                                             gets, the tickets, the limits used, the log
    POST /api/helpdesk/save {settings}       only what is sent is changed
    POST /api/helpdesk/try {config?}         the connection tried
    POST /api/helpdesk/lookup {what: servicedesks|request_types|fields|projects|issue_types|
                               priorities, ...}
    POST /api/helpdesk/sample {settings?}    a ticket as it would be
    POST /api/helpdesk/test | run | mute {key, until} | forget {key}
    GET  /api/helpdesk/log

A full administrator's. On the command line: `acme --helpdesk`, `--helpdesk-try`,
`--helpdesk-run`, `--helpdesk-test --yes`, `--helpdesk-mode off|trial|live`, `--helpdesk-log`
(each with `--json`).

## Kept where

`meta` `helpdesk:config` (the settings, the token sealed), `helpdesk:state` (which problem has
which ticket, when each was first seen, the times tickets were raised for the limits, those
closed for *back again*), `helpdesk:log` - in every backup of the database and replicated, so the
other node takes over as it is. Not in *Export and import* (set it up again there, or put the
database back).
