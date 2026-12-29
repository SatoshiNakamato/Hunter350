# SPA Bundle → API Replay
Reverse the Angular/React bundle, then drive the backend API from curl. Use when headless UI automation fights SPA state or bot sensors.

## 1. Map the API from the bundle
```bash
JS=$(curl -s https://target/account/ | grep -o 'src="[^"]*main[^"]*\.js"' | sed 's/src="//;s/"//')
curl -s "https://target/account/$JS" -o /tmp/main.js
# count + method mix
grep -o 'httpClient\.\(get\|post\|put\|delete\)(' /tmp/main.js | sort | uniq -c
# URL templates (path is built as var+"..."; collect both var names and templates)
grep -oE '\w+="?\w*\+"/{id}/[a-zA-Z_-]+"' /tmp/main.js
grep -o '"api/[a-zA-Z{}$_/-]{2,60}"' /tmp/main.js
# custom security headers the SPA sets
grep -o 'X-[A-Za-z-]{3,40}' /tmp/main.js | sort -u
```
The interceptor code (`setHeaders:{...}` in an HTTP interceptor) shows exactly what the client sends per request, including values assembled client-side.

## 2. Learn request DTOs from validation errors
Java/Jackson backends answer unknown fields with the DTO class and a reference chain:
```
UnrecognizedPropertyException: Unrecognized field "i_am_a_robot"
 (Class be.amaris...PersonalWithEmailRepeatRequestDTO)
```
Send one deliberately-wrong body and rebuild the correct body from the DTO name + bundle's `assemble...RequestDTO=function` source (it shows every field and nesting). Strict DTOs also mean no mass assignment at that endpoint — probe other endpoints instead.

## 3. Replay with the session the UI would have
1. Call the session-creation endpoint (often the first unauth POST the SPA makes) → id + secret/token.
2. Replay every mapped endpoint with the same headers the interceptor sets, pacing 1 req/10s.
3. Read error classes, not just codes: `error.captcha` vs `invalid.pattern` vs policy errors tell you which gate fired.

## 4. Captcha gates: enforce first, bypass second
- Probe a gated endpoint directly with a valid session. Next-step error (policy/validation) = gate is UI-only → report. `assertNotARobot`-class exception = server-enforced → captcha is not cosmetic.
- Client-generated captcha keys (`Math.random().toString(36).substr(2,10)` in the bundle) are only a bug if the server lets you set the expected answer, retry the same key freely, or skip the flag client-side. A server-side flag set at session creation that only the captcha endpoint clears is a solid design.
- Vision-model OCR on the captcha image (fetch it via the API, not the DOM) makes full API automation feasible — but 'OCR-capable captcha' alone is usually judged by-design; combine it with another defect (retry-forever keys, client-settable flags, no rate limit) for a reportable finding.

## 5. Signal table
| Signal | Meaning |
|---|---|
| Policy/step error without captcha error | gate is UI-only → weak, reportable |
| `assertNotARobot`-style exception | server-enforced gate, not bypassable client-side |
| Strict DTO rejection on create | no mass assignment there, try elsewhere |
| Global resource with fixed GUIDs (policies, configs) | fine, but enables forging accepted=true with valid guid |
| Java stacktrace in error JSON | Low info leak; note internal class names + pod hostnames |
| Client-controlled security header accepted | probe deeper — what ELSE does that filter trust |
