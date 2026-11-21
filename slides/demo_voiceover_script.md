# CMPE 253 Live Demo Voiceover Script (~4.5 Minutes)

Use this script while running `demo/run_demo.py` live (with `--delay 0.35`) or while voicing over a pre-recorded terminal clip in iMovie/OBS. All numbers below match the exact deterministic output of `--model logistic_regression --seed-idx 1`.

---

## Pre-Recording Setup (15 Seconds Before Hitting Record)

1. Set Terminal font to **18pt to 20pt** (dark theme, high contrast), hide macOS Dock (`Opt + Cmd + D`), and turn on **Do Not Disturb**.
2. Start your silent screen recording (`Cmd + Shift + 5` or OBS), then trigger **both scenarios automatically** with one command:

```bash
cd /Users/sp1ffygeek/Code/spartan-msai/courses/CMPE253-ThreatIntel/project
./demo/record_demo.sh
```

*(For a quick 15-second dry-run before recording, run `./demo/record_demo.sh --fast`.)*
Then drop the finished screen recording into iMovie and read the segments below while watching playback.

---

## Segment 1: Opening Context (0:00 to 0:30)

> "For the last few minutes, I want to show the core finding live in a strictly offline terminal replay. Everything here runs locally against our Logistic Regression surrogate trained on deduplicated CSIC 2010 logs, with zero interaction with live Cloudflare infrastructure.
>
> On the left side of the output, you will see the stateless per-request ML Attack Score from 1 to 99, where below 20 is Auto-Block, 20 to 50 is Managed Challenge, and above 50 is Allow. Side by side, we run our stateful 60-second sliding-window Jaccard detector."

---

## Segment 2: Scenario 1, Single-IP Mutation Loop (0:30 to 2:15)

**Run command:**
```bash
/Users/sp1ffygeek/venvs/nanolm/bin/python demo/run_demo.py \
  --model logistic_regression --seed-idx 1 --delay 0.35
```

- **As Query #1 through Query #9 scroll (~0:40 to 1:05):**
  > "We start with a valid SQL injection payload that the surrogate immediately blocks with an Attack Score near 1. Every round, the offline mutator applies syntax-preserving edits, mostly inline comments, whitespace swaps, and cumulative benign comment padding, while verifying SQL structure with `sqlparse`. Notice the stateless Attack Score stays low at first, still well inside Auto-Block."

- **Right when Query #10 triggers the Stateful Alert (~1:05 to 1:30):**
  > "Right here at Query number 10, look at the stateful telemetry column. Even though the attacker is still nowhere near bypassing the classifier, five non-identical request pairs inside the 60-second window have already crossed our 0.85 Jaccard similarity threshold. The detector fires a Reused Template Probing alert right away."

- **As Queries #15 to #34 climb into Challenge and then Allow (~1:30 to 2:15):**
  > "Now watch what happens if the WAF only relies on stateless scoring. As benign e-commerce comment words pile up, the Attack Score crosses 20 into Managed Challenge, and finally at Query number 34 it hits 50.9, crossing the Allow threshold into a full bypass.
  >
  > That gap between Query 10 and Query 34 is a 24-query defensive lead time on this specific seed. Across all 50 Allow-bypassing campaigns in our benchmark, that median lead time is 47 queries before bypass, with zero false positives across 7,522 benign requests."

---

## Segment 3: Scenario 2, Rotating Proxies + Multi-Signal JA4 Recovery (2:15 to 3:55)

**Run command:**
```bash
/Users/sp1ffygeek/venvs/nanolm/bin/python demo/run_demo.py \
  --model logistic_regression --seed-idx 1 --proxy-rotation --delay 0.35
```

- **As the command starts (~2:20 to 2:55):**
  > "Now let's test the obvious attacker countermeasure: residential proxy rotation. I am running the exact same campaign with `--proxy-rotation`, which assigns a brand-new source IP address to every single HTTP request.
  >
  > Watch the naive Per-IP detector plane. Because each IP only sends one request, per-IP rate limiting and per-IP Jaccard windows stay completely blind, dropping to 0% detection."

- **As Query #10 alerts on the Multi-Signal `(Endpoint, JA4)` plane (~2:55 to 3:40):**
  > "On the parallel Multi-Signal plane, however, we group requests by target URI endpoint plus the client's JA4 TLS fingerprint. Because an automated fuzzer reuses the same TLS stack across rotating exit nodes, the detector still links the probe sequence together and fires the exact same alert at Query number 10, again 24 queries before the stateless model gets bypassed at Query 34."

- **When the summary banner prints (~3:40 to 3:55):**
  > "And as we showed in Benchmark D of the report, if an adaptive attacker goes even further and stuffs six random nonce parameters at slow pacing, Jaccard catch drops to 26% to 30%. That is why our governance stack layers this telemetry with RFC parameter normalization and a deterministic SQL AST fallback on the ambiguous 20-to-50 tier."

---

## Segment 4: Wrap-Up & Reproducibility Close (3:55 to 4:25)

> "Every experiment, table, and figure in the report is deterministic and offline-reproducible with fixed seeds (`DATA_SEED=42`, mutation runs 0 through 4), pinned dependencies, SHA-256 dataset hashes, and 14 passing unit tests. That concludes the live demo. Thank you, and I am happy to take any questions."

---

## Backup Command (If Running Short on Time)

If you have less than 60 seconds left during a live session, run the instant fast replay:
```bash
/Users/sp1ffygeek/venvs/nanolm/bin/python demo/run_demo.py \
  --model logistic_regression --seed-idx 1 --fast --proxy-rotation
```
