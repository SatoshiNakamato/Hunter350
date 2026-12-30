---
name: hidden-parameters
description: "Hidden/undocumented parameter discovery. Use when an endpoint seems to do more than its visible params allow, to find debug flags, authz toggles, or injection surface."
metadata:
  user-invocable: "true"
---

# HTTP Hidden Parameters

## Shortcut
Brute-force parameter names with Arjun/x8/param-miner against GET and POST/JSON, watching for backend behavior changes (status, length, reflection, new fields). Mine old params from Wayback and JS files. A hidden param often unlocks debug mode, authz bypass, mass assignment, or a fresh injection point.

## Detection
- Fuzz names; a param that changes the response (size/status/reflected value/new behavior) is "live".
- False positives: reflected param that changes only the error echo, or length changes from random content. Confirm a consistent, meaningful behavior change across repeats.

## Payloads
```bash
arjun -u "https://t/api/endpoint" -m GET
arjun -u "https://t/api/endpoint" -m POST
x8 -u "https://t/" -w params.txt
x8 -u "https://t/" -X POST -w params.txt
```
High-value names to try: `debug=1`, `test=1`, `admin=1`, `role=admin`, `isAdmin=true`, `source`, `raw`, `format=json`, `callback`, `redirect`, `next`, `template`, `file`, `id`, `user_id`.
Mine historical params:
```bash
waybackurls target.com | grep '?' | unfurl keys | sort -u
```

## Bypasses
- JSON endpoints: fuzz keys in the body, not the query string; try nested keys.
- Params accepted only via a specific method/content-type -> try GET vs POST vs JSON vs multipart.

## Escalation & Impact
- Found param becomes the real bug: `debug`/`test` -> info leak/RCE; `role`/`isAdmin` -> privesc (mass assignment); `redirect`/`url` -> SSRF/open redirect; `id` -> IDOR; injectable param -> SQLi/XSS/SSTI.
- Pivot into the matching skill once discovered.

## Tools
- [Arjun](https://github.com/s0md3v/Arjun), [x8](https://github.com/Sh1Yo/x8), [param-miner](https://github.com/PortSwigger/param-miner), [waybackurls](https://github.com/tomnomnom/waybackurls), [ParamSpider](https://github.com/devanshbatham/ParamSpider).

## References
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Hidden%20Parameters
- https://github.com/s0md3v/Arjun
