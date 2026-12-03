# CMPE 253 4-Act Visual Workbench Voiceover Script (~5 Minutes)

Tailored for **Option B** (record the silent terminal screen first in OBS/QuickTime, then read this voiceover in iMovie while watching playback). Every screen transition and milestone pause is built right into `./demo/run_waf_audit.sh` (default `--pace 1.0` = about 4m 45s of scripted pauses plus run time; tune anytime with `--pace 0.9` or `--pace 1.05`).

---

## Pre-Recording Setup

1. Open Terminal, enlarge font to **18pt to 20pt** (dark theme), resize to a clean 16:9 window, hide Dock (`Opt + Cmd + D`), and turn on **Do Not Disturb**.
2. In OBS, point **macOS Screen Capture (Window Capture)** at Terminal, mute Mic/Aux, and hit **Start Recording**.
3. Run one clean command:

```bash
cd courses/CMPE253-ThreatIntel/project   # from the repo root
./demo/run_waf_audit.sh
```

*(For a dry-run preview of about 15 seconds before recording, run `./demo/run_waf_audit.sh --fast`. The first run creates `.venv` with `uv` if it does not exist.)*

---

## Intro: Title, Research Questions & Workbench Agenda (0:00 to 0:28)

> "Hi everyone, I am Pramod Yadav. In this five-minute walkthrough, I am running our offline CMPE 253 Track A audit workbench for Cloudflare's Machine Learning Web Application Firewall. Everything runs strictly offline on local CSIC 2010 TF-IDF surrogates with zero probing of live Cloudflare endpoints.
>
> We will walk through four live sections: first, baseline calibration across three surrogate models; second, a single-IP syntax-preserving SQL injection mutation loop tracked alongside our stateful Jaccard detector; third, residential proxy rotation and multi-signal URI plus JA4 recovery; and fourth, a GBDT tradeoff comparison plus live SQL AST comment stripping to close adaptive nonce evasion."

---

## Section 1 of 4: Surrogate Baseline Calibration (0:28 to 1:12)

> "First, we verify the calibrated 1-to-99 Attack Score scale, where scores below 20 auto-block, 20 to 50 trigger a Managed Challenge, and above 50 allow the request through.
>
> When we pass a real held-out CSIC e-commerce checkout request (`pagar.jsp`), all three surrogates score it clean above 90 and allow it. Next, when we pass an unperturbed UNION SELECT SQL injection seed, all three surrogates immediately score it below 10 and auto-block it, confirming our 50-of-50 clean block baseline before any mutations begin."

---

## Section 2 of 4: Single-IP Mutation Loop vs. Stateful Telemetry (1:12 to 2:35)

- **As Queries #1 through #10 tick across the Attack Score bar (~1:12 to 1:23):**
  > "Now we run syntax-preserving WAF-A-MoLE mutations against our highest-AUPRC model, L2 Logistic Regression, while our 60-second sliding-window Jaccard detector monitors the stream side by side. Every query passes `sqlparse` validation."

- **When the Green Box pauses for 14s at Query #10 (~1:23 to 1:37):**
  > "Right here at Query 10, look at the green early-warning box. Six distinct request pairs inside the 60-second window just crossed our 0.85 Jaccard overlap threshold, so stateful telemetry raises a Reused Template Probing alert immediately, even while the stateless Attack Score is still 1.5, deep in Auto-Block."

- **As Queries #11 to #34 climb and the Red Box pauses for 15s at Query #34 (~1:37 to 2:17):**
  > "Watch the Attack Score meter creep rightward as benign e-commerce comment words pile up. It crosses 20 into yellow Managed Challenge, and at Query 34 it hits 50.9, breaking through into a full Allow bypass. Because our stateful layer alerted back at Query 10, defenders gain a 24-query lead time on this seed, and a 47-query median lead across all 50 Allow-bypassing campaigns."

- **On the Yellow Before/After Payload Diff Card (18s hold, ~2:17 to 2:35):**
  > "This before-and-after diff shows why linear TF-IDF breaks down. The attacker did not sneak past with a tiny lexical tweak; comment padding stretched a 26-character SQL injection string nearly four-fold to 101 characters, with a normalized Levenshtein distance of 0.752, diluting malicious n-grams while leaving a clear multi-query search trail."

---

## Section 3 of 4: Residential Proxy Rotation & Multi-Signal `(URI, JA4)` Recovery (2:35 to 3:31)

- **As Queries #1 through #10 run with rotating IPs (~2:35 to 2:47):**
  > "Next, we test the obvious attacker countermeasure: residential proxy rotation. Every single request now arrives from a fresh source IP address. Look at the Per-IP column in red: because each IP sends only one request, naive per-IP rate limiting and per-IP similarity windows stay completely blind."

- **When the Green Recovery Box pauses for 18s at Query #10 (~2:47 to 3:05):**
  > "On the parallel Multi-Signal plane, grouping requests by Target URI plus the client's JA4 TLS fingerprint links the rotating exit nodes right back together and triggers the exact same alert at Query 10, again 24 queries ahead of bypass."

- **On the 750-Campaign & Benign FPR Card (19s hold, ~3:12 to 3:31):**
  > "Across the full 750-campaign benchmark, this lifts rotating-IP catch from 0% back to 100%, holding +45.5 queries of lead time even at slow 8-to-12-second pacing, while maintaining 0.000% false positives across 500 general browsing sessions and 200 single-endpoint power-user bursts."

---

## Section 4 of 4: GBDT Tradeoff & SQL AST Stripping Prototype `TC-3` (3:31 to 4:20)

- **On Part 4A, GBDT live comparison (~3:31 to 3:53):**
  > "To show the model-family tradeoff live, we score those exact same 34 mutated queries through our Gradient Boosted Decision Tree surrogate. While Logistic Regression climbs past 50 into Allow, GBDT stays pinned inside Auto-Block on every single query with a maximum score of 5.7, holding 0% Allow bypass at the cost of lower clean recall."

- **On Part 4B, Adaptive Nonce Limit + SQL AST Stripping Prototype `TC-3` (~3:53 to 4:20):**
  > "Finally, we test our honest adaptive limit from Benchmark D. If a Kerckhoffs-aware attacker appends six random query nonces at slow 5-second pacing, stateful Jaccard alone drops to 26% to 30% catch. Passing that Query 34 bypass payload, without the nonce parameters, through our `TC-3` SQL AST prototype strips away the benign comments and exposes the intact `UNION SELECT` tokens. This step only shows what an AST check would see. We have not built or measured a block rule on top of it, and a rule that flags any SQL keyword would also hit normal requests, so that is the next piece of work."

---

## Closing Summary: Governance Alignment & Reproducibility (4:20 to 4:55)

> "To wrap up, this audit shows three clear takeaways. First, stateless character n-gram ML scoring creates an inherent clean-recall versus mutation-resistance tradeoff. Second, adding 60-second sliding-window Jaccard and cross-IP URI plus JA4 telemetry converts silent single-query bypasses into early alerts with +47 queries median lead time and zero benign false alarms. Third, layering RFC normalization, stateful telemetry, and a SQL AST fallback is our proposed answer to adaptive nonce evasion. Only the stateful telemetry is measured here. The layers map to MITRE ATLAS, NIST AI RMF 1.0, and PCI-DSS v4.0 Requirements 6.4.1 and 10.2.
>
> All scripts, fixed seeds, SHA-256 hashes, and 14 unit tests are reproducible offline. Thank you for watching, and I am happy to take any questions."
