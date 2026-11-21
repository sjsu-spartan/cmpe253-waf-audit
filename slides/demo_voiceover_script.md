# CMPE 253 4-Act Visual Workbench Voiceover Script (~3.5 to 4.0 Minutes)

Tailored for **Option B** (record the silent terminal screen first in OBS/QuickTime, then read this voiceover in iMovie while watching playback). Every screen transition and milestone pause is built right into `./demo/run_waf_audit.sh`.

---

## Pre-Recording Setup

1. Open Terminal, enlarge font to **18pt to 20pt** (dark theme), resize to a clean 16:9 window, hide Dock (`Opt + Cmd + D`), and turn on **Do Not Disturb**.
2. In OBS, point **macOS Screen Capture (Window Capture)** at Terminal, mute Mic/Aux, and hit **Start Recording**.
3. Run one clean command (no extra banners or meta text appear on screen):

```bash
cd /Users/sp1ffygeek/Code/spartan-msai/courses/CMPE253-ThreatIntel/project
./demo/run_waf_audit.sh
```

*(For an ~18-second dry-run preview before recording, run `./demo/run_waf_audit.sh --fast`.)*

---

## Section 1 of 4: Surrogate Baseline Calibration (0:00 to 0:35)

> "To ground the audit results, here is the live offline evaluation workbench running locally against our three CSIC 2010 TF-IDF surrogates, with zero probing of live Cloudflare endpoints.
>
> First, we verify the calibrated 1-to-99 Attack Score scale, where scores below 20 auto-block, 20 to 50 trigger a Managed Challenge, and above 50 allow the request through. When we pass a normal CSIC e-commerce checkout request (`pagar.jsp`), all three surrogates score it clean above 90 and allow it. When we pass an unperturbed UNION SELECT SQL injection seed, all three surrogates immediately score it below 10 and auto-block it, confirming our 50-of-50 clean block baseline."

---

## Section 2 of 4: Single-IP Mutation Loop vs. Stateful Telemetry (0:35 to 1:50)

- **As Queries #1 through #9 tick across the Attack Score bar (~0:35 to 0:55):**
  > "Now we run syntax-preserving WAF-A-MoLE mutations against our highest-AUPRC model, L2 Logistic Regression, while our 60-second sliding-window Jaccard detector monitors the stream side by side. Every query passes `sqlparse` validation."

- **When the Green Box pauses at Query #10 (~0:55 to 1:10):**
  > "Right here at Query 10, look at the green early-warning box. Five distinct request pairs inside the 60-second window just crossed our 0.85 Jaccard overlap threshold, so stateful telemetry raises a Reused Template Probing alert immediately, even while the stateless Attack Score is still deep in Auto-Block."

- **As the score bar climbs and the Red Box pauses at Query #34 (~1:10 to 1:30):**
  > "Watch the Attack Score meter continue creeping rightward as benign e-commerce comment words pile up. It moves into yellow Managed Challenge, and at Query 34 it hits 50.9, breaking through into a full Allow bypass. Because our stateful layer alerted back at Query 10, defenders gain a 24-query lead time on this seed, and a 47-query median lead across all 50 Allow-bypassing campaigns."

- **On the Yellow Before/After Payload Diff Card (~1:30 to 1:50):**
  > "This before-and-after diff shows why linear TF-IDF breaks down. The attacker did not sneak past with a tiny edit; comment padding stretched a short SQL injection string several-fold to dilute the malicious n-gram weights, leaving a massive edit footprint that takes dozens of probes to discover."

---

## Section 3 of 4: Residential Proxy Rotation & Multi-Signal `(URI, JA4)` Recovery (1:50 to 2:45)

- **As Queries #1 through #10 run with rotating IPs (~1:50 to 2:15):**
  > "Next, we test the obvious attacker countermeasure: residential proxy rotation. Every single request now comes from a fresh source IP address. Look at the Per-IP column in red: because each IP sends only one request, naive per-IP rate limiting and per-IP similarity windows stay completely blind."

- **When the Green Recovery Box pauses at Query #10 (~2:15 to 2:45):**
  > "On the parallel Multi-Signal plane, grouping requests by Target URI plus the client's JA4 TLS fingerprint links the rotating exit nodes right back together and triggers the exact same alert at Query 10, again 24 queries ahead of bypass. Across the full 750-campaign benchmark, this lifts rotating-IP catch from 0% back to 100%, while maintaining 0.000% false positives across 500 general browsing sessions and 200 single-endpoint power-user bursts."

---

## Section 4 of 4: GBDT Tradeoff & Dual-Engine SQL AST Fallback `TC-3` (2:45 to 3:45)

- **On Part 4A, GBDT live comparison (~2:45 to 3:05):**
  > "To show the model-family tradeoff live, we score those exact same 34 mutated queries through our Gradient Boosted Decision Tree surrogate. While Logistic Regression climbs past 50 into Allow, GBDT stays pinned inside Auto-Block on every single query, holding 0% Allow bypass at the cost of lower clean recall."

- **On Part 4B, Adaptive Nonce Limit + Live SQL AST Fallback `TC-3` (~3:05 to 3:25):**
  > "Finally, we test our honest adaptive limit from Benchmark D. If a Kerckhoffs-aware attacker appends six random query nonces at slow 5-second pacing, stateful Jaccard alone drops to 26% to 30% catch. Passing that exact Query 34 bypass payload into our `TC-3` SQL AST fallback strips away the benign comments and immediately exposes the intact `UNION SELECT` tokens, blocking the request deterministically."

- **On the Final Executive Audit Scorecard (~3:25 to 3:45):**
  > "Putting all four pieces together, combining RFC normalization, stateful Jaccard and JA4 telemetry, and SQL AST fallback closes both stateless evasion and adaptive probing in a reproducible stack aligned with NIST AI RMF 1.0 and PCI-DSS v4.0. Thank you."
