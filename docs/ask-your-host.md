# What to ask your host about PHP2Shell

This page is for you if your site runs on shared or managed hosting and you have no shell access. You can't scan the server yourself, but you can ask questions that get a real answer instead of "we're protected."

## Background in one minute

- **CVE-2026-109618 and CVE-2026-109619 ("PHP2Shell")** let an attacker run code on a server through PHP. PHP fixed them on October 21, 2026 in 8.5.12, 8.4.27, 8.3.36 and 8.2.35.
- **Three more critical vulnerabilities in PHP's sessions** (CVE-2026-115560, CVE-2026-126714 and CVE-2026-129481) were fixed on November 19, 2026 in 8.6.0, 8.5.13, 8.4.28, 8.3.37 and 8.2.36. CVE-2026-129481 doesn't affect 8.2.
- **The latest security releases** are 8.6.1, 8.5.14, 8.4.29, 8.3.38 and 8.2.37 (December 17, 2026). They also fix two vulnerabilities in PHP's Apache module.
- **PHP 8.1 and older get no upstream release with these fixes.** Only a host or vendor backport can protect them.
- **Hosts often apply fixes without changing the version number,** so the version shown in your panel can look old even when it is fixed, or new when the running process is still old.

## Copy and send this

> Hello,
>
> I have questions about the PHP vulnerabilities CVE-2026-109618 and CVE-2026-109619 (PHP2Shell, fixed upstream on October 21, 2026) and CVE-2026-115560, CVE-2026-126714 and CVE-2026-129481 (sessions, fixed upstream on November 19, 2026), for my site **[your domain]**.
>
> 1. Which PHP version, and which exact build or package release, serves my site?
> 2. Is that build fixed for all five? If the version number looks older than 8.6.0, 8.5.13, 8.4.28, 8.3.37 or 8.2.36, which backported package or build contains the fixes?
> 3. When were the PHP processes serving my site (PHP-FPM, LiteSpeed or Apache) restarted after the update?
> 4. Is `session.upload_progress.enabled` turned off server-wide (in `php.ini` or as an admin setting)? PHP turns it off by default since November 19, 2026, but a setting can turn it back on.
> 5. If my site runs PHP 8.1 or older, what do you recommend: an upgrade path, or a backported fix? If a backport, from which provider?
> 6. If your control panel uses its own PHP, is that updated too?
> 7. Did you see attempts against my site before the update? Will you keep the logs available if I need them?
>
> Thank you.

## Signs of a weak answer

- **"We're protected" or "we have a firewall,"** with no version or build. A firewall helps only while you patch.
- **Only a version number,** with no build or package release, when the number is older than the fixed releases.
- **"PHP 8.1 is fine."** It isn't, unless they name a backport.
- **No answer about restarts.** An installed update does nothing until the running processes restart.
- **Upload progress turned off only in your account's `.user.ini`,** instead of an update. Several hosts and PHP's own guidance say this is too late for CVE-2026-115560. It must be set server-wide.

## What you can check yourself

You can't prove a fix without the host, but these give you clues:

- **Your control panel's PHP version selector.** It shows the branch (8.3, 8.4…). Not proof, for the reasons above.
- **A temporary `phpinfo()` page.** Upload a file containing `<?php phpinfo();`, open it once, then **delete it right away**. Look for:
  - the PHP version and **Build Date**. A build date before November 19, 2026 means the session fixes are missing. A later one is a good sign but not proof;
  - `session.upload_progress.enabled`, which should be **Off**;
  - the **Server API** line, which tells you whether PHP-FPM, LiteSpeed or Apache serves the site.
- **WordPress:** Tools → Site Health → Info → Server shows the PHP version the site uses.

## If you're worried about earlier compromise

- Ask the host to **keep the logs** before anything is reinstalled or migrated.
- Follow your host's guidance and the [NCSC-NL PHP2Shell repository](https://github.com/NCSC-NL/php2shell).
- A clean scan or a "fixed" version says nothing about what happened before the fix.

---

*Part of [whichphp](../README.md). Corrections are welcome; please include a source.*
