---
layout: post
title: "MaaS Infrastructure Profiling"
date: 2026-09-24
pid: "0401"
category: "Research"
description: "Tracking a Malware-as-a-Service panel by mapping its Telegram Dead Drop Resolver, fingerprinting its Python and Nginx backend, and documenting its OPSEC mistakes."
tags: [Malware, OSINT, Infrastructure]
pinned: true
hidden: true
---
## Intro
While hunting for fresh malware payloads on MalwareBazaar, I found a newly uploaded 64-bit Windows executable flagged as a `v20-stealer`. Dynamic analysis in ANY.RUN revealed that the malware does not rely on hardcoded Command and Control (C2) IP addresses. Instead, it uses a Dead Drop Resolver (DDR) hosted on a Telegram channel to dynamically fetch its backend infrastructure.

By decoding the C2 resolution mechanism and fingerprinting the exposed backend server, I mapped an active, publicly unattributed Malware-as-a-Service (MaaS) panel hosted out of the Netherlands. Rather than the legacy PHP setup you usually see on older commodity stealers, this one runs on a modern async Python backend with a single-page web frontend.

## Phase 1: Initial Triage and the Dead Drop Resolver (DDR)
The investigation started with a fresh sample uploaded to MalwareBazaar by threat researcher `Bitsight`.

<div class="image-container">
    <img src="{{ '/assets/img/0401/Bazaar_Listing.png' | relative_url }}" alt="MalwareBazaar Listing">
</div>

To safely see its network behavior without risking local execution, I ran the binary through the ANY.RUN sandbox. Almost immediately, the HTTP requests made it clear what was happening.

<div class="image-container">
    <img src="{{ '/assets/img/0401/AnyRun-HTTPReqs.png' | relative_url }}" alt="ANY.RUN sandbox HTTP requests showing Telegram dead drop and C2 beacon">
</div>

Instead of immediately beaconing to a malicious server, the malware first reaches out to a legitimate Telegram channel URL: `hxxps://t[.]me/kahagqhkakneh`. This technique, known as a Dead Drop Resolver (MITRE ATT&CK T1102.001), allows the operator to rotate C2 infrastructure just by editing a channel bio, bypassing static IP blocklists.

Navigating to the Telegram channel via a safe web preview revealed a tagged string in the bio:

<div class="image-container">
    <img src="{{ '/assets/img/0401/TelegramChannel_MemberCount_9-24-26-12-31.png' | relative_url }}" alt="Telegram dead drop resolver channel bio containing Base64-encoded C2 IP">
</div>

The payload reads: `[gsc]MTAzLjEwMS44NS4yNg==[/gsc]`

The `[gsc]` tags act as markers, telling the malware where to parse the string. The core payload is standard Base64. Decoding it in the terminal reveals the hidden C2 IP address:
```
$ echo "MTAzLjEwMS44NS4yNg==" | base64 -d
103.101.85.26
```

The ANY.RUN network stream also showed subsequent `POST` requests hitting `103[.]101[.]85[.]26/gate?mode=beacon`, all returning `HTTP 200 OK`. That confirmed the C2 endpoint was live and responding to check-ins at the time of analysis.

## Phase 2: Infrastructure Profiling & OPSEC Failures
Since I had the live C2 IP, I shifted to passive recon using Shodan to profile the backend host.

<div class="image-container">
    <img src="{{ '/assets/img/0401/Shodan_Part1.png' | relative_url }}" alt="Shodan host overview for 103.101.85.26 on Internalhost AS214408">
</div>

<div class="image-container">
    <img src="{{ '/assets/img/0401/Shodan_Part2.png' | relative_url }}" alt="Shodan open ports and vulnerability summary for 103.101.85.26">
</div>

The server (`103[.]101[.]85[.]26`) is hosted in the Netherlands on **Internalhost (AS214408)**, an offshore provider frequently associated with abuse-resistant hosting.

Even with a modern web stack running on the box, the server hardening looked sloppy. Shodan's passive banner matching flagged several potential CVEs based on exposed service versions (including `CVE-2020-0796` and `CVE-2023-44487`). Banner-based CVE tags can throw false positives from backported patches or proxied services, and none of them were tested via active exploitation, so I treated them as rough indicators rather than confirmed flaws.

### Exposed Services
Basic port and banner checks (no exploitation) gave a clearer picture of the host's exposure:

- **Port 3389 (RDP):** Came back `filtered`, which suggests a firewall rule or IP allowlist restricting remote desktop access.
- **Port 6379 (Redis):** Exposed directly to the public internet. Checking the port confirmed it was reachable, and `redis-cli` returned `NOAUTH Authentication required`. The operator put a password on Redis, but forgot to bind it to `127.0.0.1`.

> Note: Halfway through profiling, I refreshed the Telegram dead drop and saw the member count jump from 2 to 3. Since the sample was already public on MalwareBazaar, that could be operator activity, a bot, or just another analyst checking the same channel.

<div class="image-container">
    <img src="{{ '/assets/img/0401/TelegramChannel_MemberCount_9-24-26-17-12.png' | relative_url }}" alt="Telegram dead drop channel showing member count increased from 2 to 3">
</div>

## Phase 3: Cryptographic Forensics & The Web Backend
Checking the SSL/TLS certificate on port 443 revealed another low-effort OPSEC choice. Rather than registering a domain name to blend in with normal HTTPS traffic, the operator just generated a self-signed certificate:
```
Issuer: CN=localhost
Not Before: Aug 10 07:24:29 2026 GMT
Serial Number: 6c:1b:01:6e:a4:d9:b7:9e:1d:d6:20:f5:d8:39:70:dd:c6:91:c1:2f
```

The August 10 `Not Before` date gives a rough baseline for when this cert (and likely this node) was set up, though self-signed timestamps aren't hard proof on their own.

Sending a `GET` request to an endpoint expecting `POST` returned a `405 Method Not Allowed` along with headers that gave away the backend stack:
```
HTTP/1.1 405 Method Not Allowed
Server: uvicorn
Server: nginx/1.24.0
```

While older commodity stealers (like RedLine and StealC) usually rely on PHP panels, seeing **Uvicorn** points to an asynchronous Python backend (likely FastAPI or Starlette) sitting behind an Nginx reverse proxy.

## Phase 4: Client-Side Reverse Engineering
Sending `GET` requests to `/` or checking default FastAPI documentation paths (`/docs`, `/openapi.json`) all returned the exact same HTML skeleton: `<div id="root"></div>`.

That confirmed the frontend is a **Single Page Application (SPA)**, likely built in React or Vue, with Nginx configured with a catch-all rule to serve the compiled JavaScript bundle on incoming routes.

Because the compiled Vite bundle (`panel.js`) was served publicly with no auth gate in front of it, I pulled the file and filtered out the client-side routes defined in the frontend:
```
$ grep -oP '(?<=")/[a-zA-Z0-9_/-]+(?=")' panel.js | sort -u
# relevant routes filtered from bundle output:
/admin
/billing
/builder
/cookies
/exports
/logs
/steam
```

Combined with the beacon traffic, these routes strongly point to a commercial MaaS affiliate panel. Without logging in, I couldn't test what each backend route actually does, but `/billing` and `/builder` match affiliate subscription and stub-generation workflows, while `/cookies`, `/logs`, and `/steam` line up with typical infostealer log and session-token management.

## Detection Ideas
- Alert on non-browser processes making outbound requests to `t[.]me`, especially executables running out of user-writable paths like `AppData` or `Temp`.
- Flag HTTP responses from Telegram or paste services containing `[gsc]`-delimited Base64 payloads.
- Monitor for outbound `POST` traffic going straight to raw IP addresses on `/gate?mode=beacon`, especially over self-signed `CN=localhost` TLS certificates.

## Conclusion
Starting from a single MalwareBazaar upload, sandbox network traffic and basic host checks were enough to trace a Telegram Dead Drop Resolver back to a live Python-based MaaS backend running behind Nginx and a Vite SPA. I didn't reverse the binary itself or access the authenticated panel, so this doesn't map the entire operation, but the gap on the server side was obvious: modern web tooling paired with sloppy hosting OPSEC (a self-signed `localhost` cert, internet-facing Redis, and an unauthenticated panel bundle leaking its route layout).

### Indicators of Compromise (IOCs)

| **Type**        | **Indicator**                                                 | **Context**                                              |
| --------------- | ------------------------------------------------------------- | -------------------------------------------------------- |
| **SHA-256**     | `4697ee120e39f3ff34f645d730294122b32bb3b68622a2e58b9c9dee4892f347`                     | Initial `v20-stealer` PE64 sample (MalwareBazaar)        |
| **IPv4**        | `103[.]101[.]85[.]26`                                         | C2 / Panel Host (Internalhost AS214408, observed Sep 2026) |
| **URL**         | `hxxps://t[.]me/kahagqhkakneh`                                | Telegram Dead Drop Resolver                              |
| **URI**         | `/gate?mode=beacon`                                           | Observed C2 Beacon Endpoint                              |
| **Certificate** | `6c:1b:01:6e:a4:d9:b7:9e:1d:d6:20:f5:d8:39:70:dd:c6:91:c1:2f` | Serial number for self-signed `CN=localhost`             |