---
name: business-logic-errors
description: "Business logic flaw testing. Use when testing checkout, discounts, refunds, reviews, quantities, or any multi-step workflow where you can bend the intended rules."
metadata:
  user-invocable: "true"
---

# Business Logic Errors

## Shortcut
Walk each workflow and ask "what did the dev assume I can't do?" Try: negative/huge/zero quantities and prices, reusing one-time codes (and racing them), refund-but-keep-access, currency arbitrage, skipping/reordering steps, and tampering server-side values the UI doesn't expose. Scanners miss these — test by hand against the business rules.

## Detection
- Capture a legit workflow, then replay with manipulated values/steps and check if the final state (balance, access, order total) is wrong in your favor.
- False positives: a client-side price change that the server recomputes correctly is not a bug. Confirm the server honored your tampered value (final invoice/charge/DB state).

## Payloads
Price / quantity manipulation:
```
quantity=-1            # negative to credit balance
quantity=0             # free item
price=0.01 / price=-5  # tamper server-bound price field
delivery_fee=-10       # negative fee reduces total
coupon=SAVE50&coupon=SAVE50   # stack a single-use code (HPP / mass assignment)
```
Workflow abuse:
- Apply discount to non-discounted items by editing the server request.
- Pay in USD, request refund in EUR (conversion arbitrage).
- Buy premium -> cancel/refund -> check feature still active.
- Flip access flags with Burp Match & Replace: `"isPremium":false` -> `true`, `"role":"user"` -> `"admin"`.

## Bypasses
- Single-use coupon / vote / comment enforced non-atomically -> race it (fire N parallel requests; see race-condition skill).
- Step N trusts a value set in step 1 -> change it at step 1, or jump straight to step N skipping validation.
- Rounding: transfer sub-precision amounts (0.5 satoshi) that round down for sender but up for receiver to mint value (HackerOne #176461).

## Escalation & Impact
- Direct financial loss (free/underpriced goods, infinite refunds, minted balance) = high impact; show the completed transaction and resulting balance.
- Privilege/feature access without payment -> unauthorized access.
- Keep PoC minimal (one abused transaction) — don't rack up real charges/refunds.

## Tools
- Burp Repeater + Match & Replace (flip boolean/role flags), Turbo Intruder (race single-use actions).

## References
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Business%20Logic%20Errors
- https://portswigger.net/web-security/logic-flaws
