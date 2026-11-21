# CMPE 253 4-Act Visual Workbench Voiceover Script (~4 Minutes 10 Seconds)

Tailored for **Option B** (record the silent terminal screen first in OBS/QuickTime, then read this voiceover in iMovie while watching playback). Every screen transition and milestone pause is built right into `./demo/run_waf_audit.sh` (default `--pace 1.0` = ~4m 10s; adjust with `--pace 0.85` for ~3m 35s or `--pace 1.15` for ~4m 45s).

---

## Pre-Recording Setup

1. Open Terminal, enlarge font to **18pt to 20pt** (dark theme), resize to a clean 16:9 window, hide Dock (`Opt + Cmd + D`), and turn on **Do Not Disturb**.
2. In OBS, point **macOS Screen Capture (Window Capture)** at Terminal, mute Mic/Aux, and hit **Start Recording**.
3. Run one clean command (no extra banners or meta text appear on screen):

```bash
cd /Users/sp1ffygeek/Code/spartan-msai/courses/CMPE253-ThreatIntel/project
./demo/run_waf_audit.sh
```

*(For a ~12-second dry-run preview before recording, run `./demo/run_waf_audit.sh --fast`.)*

---

## Section 1 of 4: Surrogate Baseline Calibration (0:00 to 0:44)

> "To ground the audit results, here is the live offline evaluation workbench running locally against our three CSIC 2010 TF-IDF surrogates, with zero probing of live Cloudflare endpoints.
>
> First, we verify the calibrated 1-to-99 Attack Score scale, where scores below 20 auto-block, 20 to 50 trigger a Managed Challenge, and above 50 allow the request through. When we pass a normal CSIC e-commerce checkout request (`pagar.jsp`), all three surrogates score it clean above 90 and allow it. When we pass an unperturbed UNION SELECT SQL injection seed, all three surrogates immediately score it below 10 and auto-block it, confirming our 50-of-50 clean block baseline."

---

## Section 2 of 4: Single-IP Mutation Loop vs. Stateful Telemetry (0:44 to 2:08)

- **As Queries #1 through #10 tick across the Attack Score bar (~0:44 to 0:55):**
  > "Now we run syntax-preserving WAF-A-MoLE mutations against our highest-AUPRC model, L2 Logistic Regression, while our 60-second sliding-window Jaccard detector monitors the stream side by side. Every query passes `sqlparse` validation."

- **When the Green Box pauses for 14s at Query #10 (~0:55 to 1:09):**
  > "Right here at Query 10, look at the green early-warning box. Six distinct request pairs inside the 60-second window just crossed our 0.85 Jaccard overlap threshold, so stateful telemetry raises a Reused Template Probing alert immediately, even while the stateless Attack Score is still 1.5, deep in Auto-Block."

- **As Queries #11 to #34 climb and the Red Box pauses for 15s at Query #34 (~1:09 to 1:50):**
  > "Watch the Attack Score meter creep rightward as benign e-commerce comment words pile up. It moves into yellow Managed Challenge, and at Query 34 it hits 50.9, breaking through into a full Allow bypass. Because our stateful layer alerted back at Query 10, defenders gain a 24-query lead time on this seed, and a 47-query median lead across all 50 Allow-bypassing campaigns."

- **On the Yellow Before/After Payload Diff Card (18s hold, ~1:50 to 2:08):**
  > "This before-and-after diff shows why linear TF-IDF breaks down. The attacker did not sneak past with a tiny edit; comment padding stretched a 26-character SQL injection string nearly four-fold to 101 characters (normalized Levenshtein 0.752) to dilute malicious n-gram weights, leaving a search trail that takes dozens of probes to discover."

---

## Section 3 of 4: Residential Proxy Rotation & Multi-Signal `(URI, JA4)` Recovery (2:08 to 3:04)

- **As Queries #1 through #10 run with rotating IPs (~2:08 to 2:20):**
  > "Next, we test the obvious attacker countermeasure: residential proxy rotation. Every single request now comes from a fresh source IP address. Look at the Per-IP column in red: because each IP sends only one request, naive per-IP rate limiting and per-IP similarity windows stay completely blind."

- **When the Green Recovery Box pauses for 18s at Query #10 (~2:20 to 2:38):**
  > "On the parallel Multi-Signal plane, grouping requests by Target URI plus the client's JA4 TLS fingerprint links the rotating exit nodes right back together and triggers the exact same alert at Query 10, again 24 queries ahead of bypass."

- **On the 750-Campaign & Benign FPR Card (19s hold, ~2:44 to 3:04):**
  > "Across the full 750-campaign benchmark, this lifts rotating-IP catch from 0% back to 100%, holding +45.5 queries of lead time even at slow 8-to-12-second pacing, while maintaining 0.000% false positives across 500 general browsing sessions and 200 single-endpoint power-user bursts."

---

## Section 4 of 4: GBDT Tradeoff & Dual-Engine SQL AST Fallback `TC-3` (3:04 to 4:10)

- **On Part 4A, GBDT live comparison (~3:04 to 3:26):**
  > "To show the model-family tradeoff live, we score those exact same 34 mutated queries through our Gradient Boosted Decision Tree surrogate. While Logistic Regression climbs past 50 into Allow, GBDT stays pinned inside Auto-Block on every single query with a maximum score of 5.7, holding 0% Allow bypass at the cost of lower clean recall."

- **On Part 4B, Adaptive Nonce Limit + Live SQL AST Fallback `TC-3` (~3:26 to 3:50):**
  > "Finally, we test our honest adaptive limit from Benchmark D. If a Kerckhoffs-aware attacker appends six random query nonces at slow 5-second pacing, stateful Jaccard alone drops to 26% to 30% catch. Passing that exact Query 34 bypass payload into our `TC-3` SQL AST fallback strips away the benign comments and immediately exposes the intact `UNION SELECT` tokens, blocking the request deterministically."

- **On the Final Executive Audit Scorecard (18s hold, ~3:50 to 4:10):**
  > "Putting all four pieces together, combining RFC normalization, stateful Jaccard and JA4 telemetry, and SQL AST fallback closes both stateless evasion and adaptive probing in a reproducible stack aligned with NIST AI RMF 1.0 and PCI-DSS v4.0. Thank you."
