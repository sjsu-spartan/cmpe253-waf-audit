# CMPE 253 Presentation: Speaker Notes

Deck: `slides/Governance Audit and Stateful Telemetry of ML WAF.pdf` (18 slides). Presenter: Pramod Yadav. Target length: 12 to 15 minutes. The estimate below is 13:10.

Each slide has three parts. **Say** is a short script you can read aloud as written. **ELI5** is the same idea in everyday terms. **Show it this way** is an easier way to get the point across, such as a gesture, a whiteboard sketch, or one sentence to say before you move on. These notes follow the text on the slides and the files in `results/`. They do not describe the charts.

## The whole talk in 30 seconds

Cloudflare's firewall scores each web request from 1 to 99 using patterns of characters. I audited that design offline, with a public dataset and local copies of the model, and never touched a live endpoint. Attackers can pad a SQL injection with harmless comment text until the score passes 50, and my copies of the model were fooled this way. Finding that padding takes a median of 56.5 near-identical queries, and a detector that watches the last 60 seconds of requests raises an alert around query 11, which is 47 queries before the bypass. A patient attacker who adds random junk to each request defeats that detector, so I propose two more layers and say plainly that I did not measure them.

## Time budget

| Slide | Topic | Time | Running total |
| :--- | :--- | :--- | :--- |
| 1 | Title | 0:20 | 0:20 |
| 2 | Agenda | 0:20 | 0:40 |
| 3 | Background and documentation gaps | 0:50 | 1:30 |
| 4 | System architecture | 0:45 | 2:15 |
| 5 | Scope and research questions | 0:45 | 3:00 |
| 6 | Dataset hygiene | 0:40 | 3:40 |
| 7 | Surrogates and probe design | 0:45 | 4:25 |
| 8 | MITRE ATLAS threat mapping | 0:40 | 5:05 |
| 9 | Clean baselines | 0:35 | 5:40 |
| 10 | Probe 1 mutation results | 0:40 | 6:20 |
| 11 | Probe 1 edit distance and query cost | 0:35 | 6:55 |
| 12 | Probe 2 stateful telemetry | 1:00 | 7:55 |
| 13 | Sensitivity sweep and adaptive limit | 1:00 | 8:55 |
| 14 | Risk map | 0:35 | 9:30 |
| 15 | Control stack | 0:35 | 10:05 |
| 16 | Validity and conclusions | 0:45 | 10:50 |
| 17 | Live demo (two runs at `--delay 1.0`, about 72 s of runtime) | 1:55 | 12:45 |
| 18 | Closing | 0:25 | 13:10 |

To reach 12 minutes, give slides 3, 4, 6, 8, 14 and 15 one sentence each and run only the first demo scenario. To reach 15 minutes, add 45 seconds to slide 12. Protect slides 10, 12 and 13, because they hold the results.

---

## Slide 1: Title (0:20)

**Say**

Good morning. I'm Pramod Yadav, and this is my CMPE 253 Track A project. It is a governance audit of a machine learning web application firewall, Cloudflare's, together with a defense that watches for patterns across requests. Everything you will see was run offline, on public data and local models.

**ELI5**

A website has a robot guard at the door that gives every visitor a score. I tried to trick a copy of that guard on my own laptop, and I built a second watcher that notices when someone keeps trying.

**Show it this way**

Leave the title up and say it in one breath: "I tried to trick a copy of a firewall, and I built a way to catch the trying."

---

## Slide 2: Agenda (0:20)

**Say**

The talk has two parts. First I will cover how the edge inspection pipeline works, what is in scope, and how I built the experiments. Then I will show the results, the risk map, and the controls I recommend. The live demo comes at the end.

**ELI5**

The first half is what we are testing and how we set it up. The second half is what happened and what to do about it.

**Show it this way**

Say "setup, then results, then a demo" and move on. Do not read the agenda boxes.

---

## Slide 3: Background and documentation gaps (0:45)

**Say**

Older firewalls match requests against regular expressions, and those rules miss small changes in syntax. Machine learning firewalls like Cloudflare's score each request from 1 to 99 instead. That closes one gap and opens another. An attacker can pad a SQL injection with harmless comment text so the score drifts past 50 and the request is allowed, while the SQL still runs on the database. Prior work, WAF-A-MoLE in 2020 and AdvSQLi in 2024, shows this works. Cloudflare's public documents leave three questions open: how the model splits text, whether it links probing across IP addresses, and whether the edge reads text the way the database does. We protect four things: the database, availability, the classifier's decisions, and the security team's alert data.

**ELI5**

The guard gives each visitor a number. If a bad visitor surrounds a dangerous note with enough friendly chatter, the number goes up and the guard waves them in. We also cannot see how the real guard works, so three questions about it stay unanswered.

**Show it this way**

Write one short dangerous sentence on a whiteboard. Then add three harmless sentences around it and ask the room whether it still looks dangerous. That is the whole attack in ten seconds.

---

## Slide 4: System architecture (0:45)

**Say**

This is the pipeline I audit. A request enters, is normalized, is cut into character pieces of two to five characters, and is scored by the model. The gateway then acts on the score. Under 20 is blocked, 20 to 50 gets a managed challenge, and over 50 is allowed. The bottom row is what I propose to add. Layers 5A to 5C keep a rolling 60 second window, compare requests by Jaccard similarity, and group them by page and TLS fingerprint across IP addresses. Layer 5D sends scores in the uncertain 20 to 50 band to a SQL parser check. I built and measured 5A to 5C. Layer 5D is a proposal.

**ELI5**

Think of airport security. A scanner gives every bag a number, and a gate acts on that number. Our addition is a watcher in a booth who notices when the same person keeps coming back with slightly different bags.

**Show it this way**

Use two hand gestures. Point to the top row and say "this exists". Point to the bottom row and say "this is what I add".

---

## Slide 5: Scope and research questions (0:50)

**Say**

Scope first. Everything is offline. I used Cloudflare's public documents, the CSIC 2010 dataset, local models that use the same character-pattern idea, mutations in the style of WAF-A-MoLE, and replayed request logs. I never touched a live Cloudflare endpoint, its production weights, or customer rules. There are two research questions. RQ1 asks how much SQL injection mutations that stay valid weaken blocking below 20 and allowing above 50. RQ2 asks whether a 60 second Jaccard check, combined with grouping by URI and JA4, can catch the probing before a bypass while flagging fewer than 0.1 percent of normal traffic. Both questions come with numbers attached, so both could have failed.

**ELI5**

The first question is "can they get in?" The second is "can we see them coming, without bothering ordinary shoppers?"

**Show it this way**

Put the two questions on your fingers: one finger for "can they get in", two for "can we see them coming". You will reuse the same two fingers on slides 10, 12 and 18.

---

## Slide 6: Dataset hygiene (0:45)

**Say**

CSIC 2010 starts with 97,065 requests. I removed 4,014 rows from four static pages that appear under both labels, because the difference sits in headers and cookies that my models do not read. I then removed 58,466 exact duplicates. Together that is 62,480 records. What is left is 34,585 unique requests, split 70, 15 and 15 with seed 42, which gives 24,209 for training and 5,188 each for validation and test, with zero overlap between the splits. I also wrote 50 SQL injection seeds in six categories, and all 50 start blocked on all three models.

**ELI5**

Before a practice test you remove repeated questions, or the student just memorizes the answers. You also remove any question that carries two different answer keys, because the grader cannot score it fairly.

**Show it this way**

Read the table as a funnel: 97 thousand, minus two bites, ends at 34 thousand. Say each subtraction out loud and skip the other columns.

---

## Slide 7: Surrogates and probe design (0:45)

**Say**

The method has three stages. In stage one, a character n-gram TF-IDF vectorizer feeds three models: logistic regression, a 200-tree random forest, and gradient boosted trees. I map each model's probability onto the 1 to 99 Attack Score. In stage two, Probe 1 runs six SQL mutation operators for up to 20 rounds with 4 candidates per round, across 50 seeds and 5 random runs. That is 750 campaigns, and every query passed the SQL parser's validity check. In stage three, Probe 2 keeps a rolling 60 second window of up to 20 requests and fires when at least 5 pairs have Jaccard similarity of 0.85 or higher, tracked by IP and by URI plus JA4.

**ELI5**

First I built three practice guards. Then a pretend attacker rewrote a dangerous note again and again, keeping whichever version scored best. Then a watcher compared the recent notes to see whether they looked alike.

**Show it this way**

Draw three boxes on the board, labeled guards, attacker, and watcher. Tick each one off as you say it.

---

## Slide 8: MITRE ATLAS threat mapping (0:40)

**Say**

I used MITRE ATLAS, a catalog of attack techniques against AI systems, so each threat has a standard name. Path 1 is syntax-preserving SQL injection evasion, which threatens database and model decision integrity. Its signals are high Jaccard similarity and disagreement between the SQL parser and the ML score. Path 2 is boundary extraction, where an attacker probes from rotating IP addresses to learn where the model draws its line, and its signal is near-duplicate probes sharing a URI and a JA4 fingerprint. Path 3 is parsing asymmetry and denial of service. I test paths 1 and 2 here. Path 3 is mapped from documentation only.

**ELI5**

ATLAS is a field guide with names for the ways people attack AI systems. Path 1 disguises the dangerous note. Path 2 knocks many times from many addresses to learn where the guard's line is. Path 3 sends oddly packed requests to slow the guard down.

**Show it this way**

Say "tested, tested, not tested" while you touch the three rows in order. The audience then knows exactly what the later evidence covers.

---

## Slide 9: Clean baselines (0:45)

**Say**

Before attacking anything, I checked that the models work on a clean test set of 5,188 requests. All three land between 0.980 and 0.992 AUPRC, and all three block every one of the 50 unperturbed seeds. Logistic regression has the best AUPRC, 0.9920, and the best recall, 0.9227, at a false positive rate of 0.0122. Gradient boosted trees have the highest precision, 0.9936, and the lowest false positive rate, 0.0046, but recall is lower at 0.8466. Keep that recall figure in mind, because it matters on the next slide.

**ELI5**

This is a quiz before the attack. All three guards pass it. One catches the most bad requests, and another wrongly flags the fewest good ones.

**Show it this way**

Skip the charts. Say only two numbers for each of the first two models, recall and false positive rate, and tell the room you will come back to them.

---

## Slide 10: Probe 1 mutation results (1:00)

**Say**

Now the attack. Syntax-preserving mutations get past the block tier on 64.0 percent of logistic regression campaigns, plus or minus 3.7, and 20.0 percent, plus or minus 5.3, reach a full allow. Random forest loses 79.6 percent of its blocks, but never reaches allow. Gradient boosted trees lose only 2.0 percent. That answers RQ1 with a tradeoff. The model with the best clean scores was the easiest to push past 50, and the model that resisted best gave up some recall. All 50 allow-level bypasses come from logistic regression. These are results against my local models. They are not a Cloudflare bypass rate.

**ELI5**

Logistic regression works like a points tally. Suspicious chunks of text add points against the visitor and harmless words add points in favor, so enough harmless words win. Boosted trees ask a series of yes or no questions instead, so friendly chatter does not outvote the danger as easily.

**Show it this way**

Use a jar of coins. Each suspicious chunk drops in a red coin, each harmless word drops in a green coin, and the tally model counts the coins. Say that the tree explanation is my reading and I did not test it.

---

## Slide 11: Probe 1 edit distance and query cost (0:45)

**Say**

My proposal predicted small edits, a normalized edit distance near 0.18. The data disagreed. Allow-level evasions average 0.854, with a standard deviation of 0.083 across 50 cases, so the attacker has to bury the payload in padding. The search also takes time. It needs a median of 56.5 queries, with an interquartile range of 42.8 to 69.8, over a median of 14.5 rounds. Fifty-six near-identical requests from one source is loud, and that is exactly what Probe 2 listens for. Both numbers describe logistic regression only, because only that model reached allow.

**ELI5**

I guessed the attacker would change about 18 characters out of every 100. In fact roughly 85 out of 100 end up different or added. It is like hiding one short sentence inside a long, boring paragraph, and it took about 56 tries to find the right amount of boring.

**Show it this way**

Use the demo payload as the example. The original injection is 26 characters, and the bypass that the demo reaches at query 34 is 101 characters, almost four times longer. Say "same attack, four times the length".

---

## Slide 12: Probe 2 stateful telemetry (1:15)

**Say**

The detector fires at a median of query 11. The attacker's bypass comes at query 56.5, so the warning arrives 47.0 queries early, and it catches all 50 allow-level evaders before they get through. If the attacker changes IP address on every request, a per-IP watcher sees nothing, 0 percent, because each address sends one request. Grouping by URI and JA4 brings detection back to 100 percent. At slow pacing, 8 to 12 seconds between queries, the lead is still 45.5. Against the earlier bar of leaving the block tier at score 20, 97.25 percent of 364 campaigns are caught first. On normal traffic it raised no alarms across 500 simulated sessions with 7,522 requests, and none across 200 bursts to a single URI. Two caveats. All 50 of those evaders are logistic regression, and the benign sessions are simulated from CSIC rather than real users.

**ELI5**

The watcher remembers the last minute of requests and compares them in pairs. Jaccard similarity measures how much two requests overlap, from 0 for nothing in common to 1 for identical. When five or more pairs are at least 85 percent alike, a bell rings. The attacker keeps sending near-copies, so the bell rings around try 11, and the attacker only gets through around try 56.

**Show it this way**

Do Jaccard on the whiteboard with two small word lists. Write union, select, 1, 2, 3 on one side and union, select, 1, 2, 4 on the other. Four words are shared out of six in total, so the score is 0.67. With the detector's own tokenizer on a real query, changing letter case or whitespace scores 1.00 and adding one comment scores 0.75, so near-copies cluster even when the text differs. For rotating IPs, say that the fingerprint is like handwriting: the same tool writes the same way from any address.

**If asked**

The rotating-IP run replays the same queries with a new IP each time, so its numbers match the single-IP run by construction. The informative row is the 0 percent per-IP result.

---

## Slide 13: Sensitivity sweep and adaptive limit (1:10)

**Say**

I tried 35 settings, five window lengths from 15 to 300 seconds and seven thresholds from 0.60 to 0.95. My chosen setting, 60 seconds and 0.85, catches 100 percent with 0.00 percent false alarms, and it sits inside a wide flat area. Loosening the threshold to 0.60 makes ordinary shoppers trigger the alarm, in 18.2 percent of sessions at 60 seconds and 25.6 percent at 120 seconds or longer. Tightening to 15 seconds and 0.95 drops catch to 74.0 percent. Here is the limit. An attacker who knows the rule adds 6 random parameters to every request and paces at 5 seconds or slower. Jaccard then catches only 26 to 30 percent. At 2.5 second pacing, a volume cap of 20 requests still catches everything. I chose the setting using the same benign data I report on, so treat the 0.00 percent as optimistic.

**ELI5**

There are two dials. One sets how long the watcher remembers, and the other sets how alike two requests must be to count as copies. Too loose and the bell rings for normal shoppers. Too strict and it misses the attacker. A smarter attacker sprinkles random junk on every request so nothing looks alike, and then the watcher mostly misses.

**Show it this way**

Name the two corners "too twitchy" and "too sleepy", and say the chosen setting is in the calm middle. Then tell the room you are showing the failure on purpose, because it is why the next slides add more layers.

---

## Slide 14: Risk map (0:35)

**Say**

The risk map scores six risks as likelihood times impact on 1 to 5 scales. R1, SQL injection evasion, falls from 20, Critical, to 8, Medium, using CI red-teaming OC-1 plus the proposed TC-1 and TC-3. R2, boundary extraction, and R3, parsing, both fall from 12, High, to 4, Low. The scores after controls are my judgment on anchored scales. I did not measure them. The only measured control is the stateful detector, and it supports the R2 score. The R1 reduction rests on controls that are proposed.

**ELI5**

A risk map is a list of worries. Each worry gets a likelihood number and an impact number, and you multiply them, so 4 times 5 is 20. The after-fix score is what you expect once the fixes are in.

**Show it this way**

Hold up just two numbers for R1, 20 and 8, and say what the arrow between them depends on. Do not read all six rows.

---

## Slide 15: Control stack (0:35)

**Say**

There are six controls. TC-2, the 60 second Jaccard and JA4 telemetry, is the one I measured. TC-1 is strict RFC normalization with an allowlist and fail-closed caps, and TC-3 is a SQL parser fallback on the 20 to 50 band. Both are proposals. OC-1 is a CI mutation red-team gate, OC-2 is a four hour false-positive response target, and OC-3 is weekly drift audits with canary rollbacks. Each control maps to lines in NIST AI RMF 1.0 and PCI-DSS v4.0, so an auditor can see which control answers which requirement.

**ELI5**

Some fixes are machines and some are routines for people. The table matches each fix to the checklist an auditor uses, so nobody has to guess which fix covers which rule.

**Show it this way**

Say the words "built" or "proposed" in front of each control as you name it. Only TC-2 gets "built".

---

## Slide 16: Validity and conclusions (0:45)

**Say**

There are four limits. My models are local TF-IDF copies, so they do not reproduce Cloudflare's weights or give its bypass rate. CSIC 2010 is older URL-encoded shop traffic, not JSON or GraphQL. Dropping 4,014 rows keeps leakage out, but it puts header-only attacks out of scope. Slow, nonce-stuffed probing cuts Jaccard catch to 26 to 30 percent, and TLS randomization could split the JA4 groups. The conclusion is that neither the ML score nor Jaccard telemetry is enough alone. The slide says the proposed TC-1 and TC-3 close the adaptive gaps. I would say they are the proposed answer, because I measured the detector and not those two.

**ELI5**

Our practice guard is a copy, our data is old, we threw some data away, and a clever attacker can adapt. So one layer of defense is not enough, and stacking layers is the safer bet.

**Show it this way**

Count the four limits on your fingers and keep each to one phrase: copy, old data, thrown-away rows, adaptive attacker.

---

## Slide 17: Live demo (1:40)

**Say**

I will run two short replays. In the first, one IP address mutates a union select injection. The attack score stays low for a long time, then climbs, and at query 34 it reaches 50.9, which the firewall would allow. The Jaccard detector alerted at query 10, while the score was still 1.5, so that is 24 queries of warning. In the second run, every query comes from a new IP address. The per-IP view is blind, but grouping by URI and JA4 still alerts at query 10. This is one campaign. Across all 50, the median lead is 47 queries.

Run from the `project/` directory:

```bash
.venv/bin/python demo/run_demo.py --model logistic_regression --seed-idx 1 --delay 1.0
.venv/bin/python demo/run_demo.py --model logistic_regression --seed-idx 1 --proxy-rotation --delay 1.0
```

**ELI5**

Each row on the screen is one knock on the door, with the guard's score beside it. The watcher rings its bell at knock 10, and the guard lets the attacker in at knock 34. In the second run the attacker changes address every knock, and only the smarter watcher still notices.

**Show it this way**

Before you press enter, tell the room to watch two columns, the guard's score and the watcher's status, and that the watcher changes first. After the first run, say "ten, then thirty-four" and let the gap do the work.

**Notes for you**

Each run takes about 36 seconds at `--delay 1.0` and about 14 seconds at the default `--delay 0.35`. The slide's title says "5-min terminal walkthrough", but two runs take about 72 seconds, so do not promise five minutes. The 4-act workbench `./demo/run_waf_audit.sh` takes about 4 minutes 45 seconds of pauses plus run time, so keep it for Q&A. If the terminal misbehaves, add `--fast` or play `demo/CMPE 253 Demo- 2026-11-21 13-40-26.mov`, but I could not read that video's length, so watch it once first. The demo needs `data/`, `models/` and `results/probe1_traces.json`, which are untracked.

---

## Slide 18: Closing (0:30)

**Say**

To close, I recommend pairing the ML attack score with a 60 second URI and JA4 Jaccard watcher and a SQL parser fallback. I measured the first two layers and propose the third. The audit is reproducible, with seed 42, five mutation runs, SHA-256 hashes, and 14 passing unit tests. Thank you. I am happy to take questions.

**ELI5**

Use belts and braces. One layer scores each request, one watches for patterns, and one checks the grammar. If a clever attacker slips past one, another can still catch them.

**Show it this way**

Hold up two fingers for the two questions from slide 5 and say the answers: yes they can get in, and yes we can see them coming, until they slow down and add junk.

---

## Questions you may get

**Does this say anything about Cloudflare itself?** No. It measures a model family on public data. A real Cloudflare bypass rate would need authorized testing.

**Why did random forest never reach allow but lose 79.6 percent of blocks?** Its scores stayed below 30, so mutations pushed requests out of the block tier into the challenge tier, not into allow.

**Is 100 percent catch plausible?** It holds for 50 non-adaptive logistic regression campaigns whose probes share a template by design. Slide 13 shows what happens when the attacker adds random parameters.

**How were 60 seconds and 0.85 chosen?** From the 35-setting sweep, on the same benign data I report on. They sit on a flat zero-false-alarm area, but I did not pick them on a separate holdout.

**What does the SQL parser fallback add?** It strips comments so padding no longer hides the keywords. The demo prints the stripped SQL for one payload and makes no block decision, and I have no detection or false-positive rate for it. A keyword-only rule would flag about 20 percent of normal CSIC requests with parameters, mostly the words ON and OFF in checkbox values, so the real rule has to be more specific.

**What about real attackers using SQLMap?** Not tested. Its traffic is less template-like than my mutation loop, so the Jaccard signal could be weaker.

**How do I know the benign false-positive figure is fair?** The sessions are simulated from CSIC requests with human-like gaps, and zero flags in 7,522 requests puts the 95 percent upper bound near 0.04 percent per request. At the session level, zero of 500 only supports a bound near 0.6 percent, so "under 0.1 percent" holds per request and not per session.

**Reproducibility?** `DATA_SEED=42`, mutation seeds 0 to 4, traffic seeds 0 to 4, pinned `requirements.txt`, SHA-256 dataset hashes in `DATA_REFERENCE.md`, and 14 unit tests.

## Check before you present

- Slide 16 says TC-1 and TC-3 "close adaptive gaps", and the closing slide lists the SQL parser fallback beside measured work. Say "proposed" out loud on both, because only the detector was measured.
- The slide 12 point that all 50 evaders are logistic regression is the first thing a hostile reviewer will find. Say it before they do.
- Slide 14 scores after controls are judgments. Say so.
- `presentation_outline.md` still describes the old 14-slide deck, so do not use it for timing.
- Run a timed rehearsal. The budget above is an estimate. Only the demo timings were measured.
