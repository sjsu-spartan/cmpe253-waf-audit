# CMPE 253 Demo Voiceover Script (about 4 minutes 45 seconds)

Tailored for **Option B** (record the silent terminal screen first in OBS/QuickTime, then read this voiceover in iMovie while watching playback). Every screen change and pause is built into `./demo/run_waf_audit.sh` (default `--pace 1.0` is about 4m 45s of scripted pauses plus a few seconds of run time; tune with `--pace 0.9` or `--pace 1.05`).

The script is written the way you would say it. Each part lists the time window on screen and a word count. At a calm 140 to 150 words per minute, about 2.4 words fit in each second, so a part fits if its word count is under its window times 2.4. Timecodes come from the measured pauses in `demo_showcase.py` at the default pace. Each time below is when that box appears on screen. Row-by-row output adds a few seconds of run time on top, so expect drift of up to about 10 seconds by the end.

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

## Intro: Title, questions, and agenda (0:00 to 0:28)

> "Hi everyone, I'm Pramod Yadav. This is a short walkthrough of my CMPE 253 audit of a machine learning firewall, the kind Cloudflare uses. Everything runs offline, on public data and models I trained myself. I never touched a live Cloudflare site. There are four parts, and I'll point out what to watch in each one."

*(56 words for a 28 second window)*

---

## Part 1 of 4: Do the models work on normal traffic? (0:28 to 1:11)

> "First, a quick check that the models work. Every request gets a score from 1 to 99. Below 20 is blocked. From 20 to 50, the visitor gets a challenge. Above 50, it's let through. Here's a normal checkout request from the dataset. All three models score it above 90 and let it through, which is right. Now an unmodified SQL injection. All three score it below 10 and block it. That matters, because every attack we try later starts out blocked."

*(82 words for a 43 second window)*

---

## Part 2 of 4: One attacker, one IP address (1:11 to 2:32)

- **As queries 1 through 10 tick by (1:11 to 1:20, 20 words):**
  > "Now the attack. A script keeps rewriting the same injection. The model scores each version, and our detector watches alongside."

- **When the green box appears at query 10 and holds (1:20 to 1:59, 61 words):**
  > "Stop here, at query 10. The green box is our detector sounding the alarm, because six pairs of requests are nearly identical. The firewall's score is still 1.5. It's blocking everything. Now keep watching the score. The attacker keeps adding harmless words to the comments, and the score creeps up. It crosses 20, and the firewall switches from blocking to challenging."

- **When the red box appears at query 34 and holds (1:59 to 2:14, 29 words):**
  > "There it is. Query 34, score 50.9. The firewall would let this through. But our detector warned us 24 queries earlier. Across all 50, the typical warning is 47."

- **On the yellow before and after card (2:14 to 2:32, 35 words):**
  > "Here's what the attacker had to do. The original injection is 26 characters. The version that got through is 101, almost four times longer. It's mostly padding, and that's why it took so many tries."

---

## Part 3 of 4: The attacker changes IP address every time (2:32 to 3:28)

- **As queries 1 through 10 run with rotating addresses (2:32 to 2:43, 22 words):**
  > "Now the obvious counter-move. The attacker switches IP address on every request. The red column tracks each address alone, and it's blind."

- **When the green recovery box appears at query 10 (2:43 to 3:09, 37 words):**
  > "On the other side, we group requests by the page they hit and the attacker's TLS fingerprint. That ties the different addresses back together. Same alarm, at query 10, still 24 queries before the attack gets through."

- **On the results card near the end (3:09 to 3:28, 40 words):**
  > "Across the 50 attacks that got through in my tests, switching addresses drops a per-address detector to zero. Grouping by page and fingerprint brings it back to 100 percent. And on 500 simulated shopping sessions, it raised no false alarms."

---

## Part 4 of 4: A different model, and the limit (3:28 to 4:11)

- **On the model comparison (3:28 to 3:50, 50 words):**
  > "Now a different model. Here are the same 34 rewritten attacks, scored by gradient boosted trees. The first model gave way at query 34. This one barely moves. Its highest score is 5.7, so it blocks every one. The tradeoff is that it misses more real attacks on normal days."

- **When the adaptive attacker section appears (3:50 to 4:11, 49 words):**
  > "Last, the limit. If the attacker adds random junk and slows down, my detector catches only 26 to 30 percent. A second check that reads the SQL could help. Here it strips the comments and exposes the UNION SELECT. It doesn't block anything yet, and I haven't tested it."

---

## Closing: Summary (4:11 to 4:45)

> "To wrap up, three takeaways. First, the model that does best on normal traffic can be the easiest to fool. Second, watching the pattern gave about 47 queries of warning, with no false alarms on my simulated traffic. Third, I'd add two more layers. Those are proposals I haven't measured. It's all reproducible offline. Thanks for watching."

*(57 words for a 34 second window)*
