# CMPE 253 Presentation: Talking Points

Deck: `slides/cmpe253_presentation.tex` (14 slides, built to `slides/cmpe253_presentation.pdf`). Title: Governance Audit and Stateful Telemetry Threat Mapping of Cloudflare Machine Learning Web Application Firewall. Presenter: Pramod Yadav.

Target length: 14 minutes (13 slides plus a short live demo). The slide 1 footer now reads "Talk: about 14 min including a short live offline demo" (it said 20 min plus 5 min before).

Every number below was checked against `results/*.json` and `results/probe2_sweep.csv` from a fresh run of the pipeline. Where a slide claim goes beyond what the results files show, the note says so.

## The whole talk in 30 seconds

- Cloudflare scores each request from 1 (malicious) to 99 (clean) with a character n-gram ML model. We audited that design offline, using the public CSIC 2010 dataset and local surrogate models. We never touched a live endpoint.
- Probe 1: syntax-preserving SQL injection mutations beat the stateless scorer. Logistic Regression loses 64.0 percent of Auto-Block and 20.0 percent of Allow decisions. Random Forest loses 79.6 percent of Auto-Block. GBDT holds, at lower clean recall.
- A black-box attacker needs a median of 56.5 queries to reach Allow. That many near-duplicate queries leaves a trail.
- Probe 2: a 60 second sliding-window Jaccard detector, plus grouping by URI and JA4 TLS fingerprint, alerts at median query 11. That is 47 queries before the bypass, with 0 false alarms on simulated benign traffic.
- A slow attacker who adds random nonce parameters defeats the Jaccard check alone (26 to 30 percent catch). We propose a SQL AST fallback for that case. We did not measure it.

## Time budget

| Slide | Topic | Time | Running total |
| :--- | :--- | :--- | :--- |
| 1 | Title and scope | 0:40 | 0:40 |
| 2 | Motivation and RQs | 0:55 | 1:35 |
| 3 | Architecture and scope | 0:50 | 2:25 |
| 4 | Evidence and gaps | 0:45 | 3:10 |
| 5 | MITRE ATLAS mapping | 0:50 | 4:00 |
| 6 | Risk register | 0:50 | 4:50 |
| 7 | Setup and baselines | 0:55 | 5:45 |
| 8 | Probe 1 results | 1:30 | 7:15 |
| 9 | Edit distance and query cost | 0:45 | 8:00 |
| 10 | Probe 2 results | 1:30 | 9:30 |
| 11 | Sweep and adaptive test | 1:15 | 10:45 |
| 12 | Control stack and governance | 0:45 | 11:30 |
| 13 | Limits and conclusion | 0:50 | 12:20 |
| 14 | Live demo (two runs at `--delay 1.0`, about 72 s of runtime) | 1:45 | 14:05 |

- To reach 12 minutes: shrink slides 4, 5 and 12 to 20 seconds each (one sentence, then move on) and run only demo Scenario 1 at `--delay 1.0` (about 36 seconds).
- To reach 15 minutes: take the extra 45 seconds on slide 10 and narrate over both demo runs.
- Slides 8, 10 and 11 hold the results. Protect their time first.

## Glossary in plain words

- **WAF:** web application firewall. Sits in front of a site and blocks bad requests.
- **Attack Score:** Cloudflare's 1 to 99 rating. Low means malicious. Under 20 blocks, 20 to 50 gets a challenge, over 50 is allowed.
- **Character n-gram:** a short run of characters, such as `UNI` or `ION`. The model counts these runs and scores the request from the counts.
- **Surrogate:** our own local model that stands in for the real, hidden Cloudflare model.
- **Mutation:** a rewrite of a SQL injection string that still runs on the database, such as extra comments or different spacing.
- **Stateless:** judges each request on its own. **Stateful:** remembers recent requests and looks at the pattern.
- **Jaccard similarity:** overlap between two sets of tokens, from 0 (nothing shared) to 1 (identical).
- **JA4:** a fingerprint of a client's TLS handshake. Requests from the same tool tend to share it even when the IP changes.
- **Lead time:** how many queries before the bypass our alert fires.
- **AUPRC:** area under the precision-recall curve. Higher is better at separating attacks from normal traffic.
- **FPR:** false positive rate. The share of normal traffic wrongly flagged.
- **Kerckhoffs-aware attacker:** one who knows exactly how the defense works.

---

## Slide 1: Title and scope guardrail (0:40)

**ELI5**

- A website has a robot guard at the door that gives every visitor a score. We tested how to fool that guard, using our own copy of it on our own computer. We never touched the real one.
- We also built a second watcher that looks for someone trying again and again.
- Our copy is a stand-in. It behaves like the real kind of guard, but it is not Cloudflare's guard.

**Say**

- This is an audit of a machine learning web application firewall, Cloudflare's, done offline.
- Thesis in one line: a stateless n-gram scorer can be mutated past, but finding the mutation takes dozens of probes, and a stateful detector can see those probes first.
- The guardrail: everything runs on local compute with CSIC 2010 and TF-IDF surrogates. No live Cloudflare endpoint was probed.
- Frameworks we map to: MITRE ATLAS, NIST AI RMF 1.0, PCI-DSS v4.0.

**If asked**

- Why offline? Probing a production WAF is unauthorized testing. The surrogates measure the behavior of this model family, not Cloudflare's own bypass rate (slide 13).

---

## Slide 2: Why stateless ML WAFs fail (0:55)

**ELI5**

- The guard looks at each visitor alone and gives a score from 1 (looks bad) to 99 (looks fine).
- A bad visitor hands over a note with a dangerous instruction. The guard says no. So the bad visitor wraps the note in lots of harmless chatter until the score looks fine.
- But finding the right amount of chatter takes many tries, and each try is a knock on the door. Dozens of near-identical knocks in a minute look odd.
- RQ1 asks how often the chatter trick works. RQ2 asks whether a second watcher can notice the knocking before the trick works, without bothering ordinary shoppers.

**Say**

- Regex rules such as OWASP ModSecurity CRS miss small syntax variants and need constant tuning. Cloud providers moved to ML scoring. Cloudflare's Attack Score rates requests from 1 to 99.
- Evading an ML WAF is harder than adding image noise. The mutated SQL must still run on the database. Prior work shows it can be done: Appelt 2014, WAF-A-MoLE 2020, AdvSQLi 2024.
- The angle we add: an attacker cannot guess a bypass in one try. Each guess is a query, and the guesses look alike. PRADA (Juuti 2019) used the same idea for model-extraction attacks.
- Read the two boxes: the stateless view scores each request alone. The stateful view keeps a rolling 60 second window.
- State the two questions. RQ1: how much do mutations weaken Block and Allow? RQ2: can a Jaccard plus URI and JA4 detector catch the loop before the bypass, with benign false alarms under 0.1 percent?

**Why it matters**

- Both RQs have a number attached, so each can fail. Say that. It sets up the honest limits on slide 13.

---

## Slide 3: Audited pipeline and scope (0:50)

**ELI5**

- Think of a building entrance. A request walks in and is tidied up so odd encodings are written the normal way. It is cut into small letter chunks, scored, and sent to the gate.
- The gate has three outcomes: under 20 stop, 20 to 50 ask a puzzle, over 50 let in.
- Our addition sits next to the gate: a logbook watcher, plus a second reader that checks the grammar of the text.
- In scope and out of scope just says we practiced on a model of the building, not the real one.

**Say**

- Walk the figure left to right: edge ingestion (JA3 and JA4, RFC normalization), tokenization into character n-grams of length 2 to 5, the ML Attack Score, the decision gateway, then our proposed layer of stateful telemetry plus an AST fallback.
- Decision tiers: under 20 Block, 20 to 50 Challenge, over 50 Allow.
- Four protected assets: database integrity, application availability (false-positive churn), classifier decision integrity, SIEM telemetry fidelity.
- In scope: public Cloudflare docs, CSIC 2010, local surrogates, WAF-A-MoLE style mutations, replayed telemetry. Out of scope: live endpoints, production weights, training logs, customer rulesets.

**Points to land**

- The tiers matter later. Probe 1 reports two bypass levels: leaving Block (score at least 20) and reaching Allow (over 50).

---

## Slide 4: Evidence inventory and documentation gaps (0:45)

**ELI5**

- This is the source list for the audit. Four kinds of source: what the company said publicly, what the rule books say, how attacks work, how defenses work.
- A gap is something the company's public pages do not tell us. Gap 1: how the letter chunks are made. Gap 2: whether the guard links one attacker across different addresses. Gap 3: whether the tidy-up step reads text the same way the database does.
- Each gap is a question we cannot answer from the outside, so we test around it.

**Say**

- The audit rests on 11 sources, DOC-01 to DOC-11, in four groups: vendor docs, standards, attack research, defense research.
- Vendor docs tell us the scoring scale, the tiers and JA3/JA4 fingerprinting. They do not tell us the model internals.
- Three gaps in the public documentation:
  1. Tokenization opacity: n-gram bounds, vocabulary size and regularization are not published, so comment-dilution risk cannot be checked.
  2. Cross-IP correlation: the docs do not say whether low-and-slow template probing is correlated across rotating IPs.
  3. Normalization parity: no formal check that edge Unicode and multipart handling matches the origin database parser.
- Our probes target gaps 1 and 2. Gap 3 is covered by control TC-1 but not tested.

**Time saver**

- If short on time, say only the three gap titles.

---

## Slide 5: MITRE ATLAS threat mapping (0:50)

**ELI5**

- MITRE ATLAS is a field guide that names the ways attackers go after AI systems. We use it so each threat has a standard name.
- Path 1: disguise the bad note so the score looks fine.
- Path 2: knock many times from many addresses to learn where the guard draws its line, which is a way to copy the guard.
- Path 3: send oddly packed requests that slow the guard down until it times out and waves things through.
- For each path we list the trace it leaves behind and the fix that goes with it.

**Say**

- Three attack paths, each tied to a technique, an entry point, a measurable signal and a control.
- Path 1, syntax-preserving evasion (R1): `AML.T0015`, `AML.T0040`, `AML.T0043`. Signal: Jaccard alerts and AST versus ML score disagreement. This is what Probes 1 and 2 test.
- Path 2, black-box boundary extraction (R2, R5): `AML.T0024`, `AML.T0042`, through rotating residential proxies. Signal: near-duplicate probes grouped by URI plus JA4.
- Path 3, parsing asymmetry and complexity DoS (R3): `AML.T0029`, `AML.T0035`. Signal: tokenizer CPU spikes and parse timeouts.
- Principle: every path links an ATLAS technique to an asset, a SIEM signal and a control.

**Points to land**

- Paths 1 and 2 are tested empirically here. Path 3 is mapped from documentation only. Say that out loud.

---

## Slide 6: Risk register (0:50)

**ELI5**

- A risk register is a list of worries. Each worry gets a likelihood score and an impact score, from 1 to 5, and the two are multiplied. For example, 4 times 5 is 20.
- The colored grid sorts the products into Low, Medium, High and Critical.
- Residual means the score after the fixes are in place. R1 goes from 20 to 8.
- These after-fix scores are our own judgment. We did not measure them.

**Say**

- Six risks, scored likelihood times impact on 1 to 5 scales. Tiers: Low 1 to 5, Medium 6 to 10, High 11 to 15, Critical 16 to 25.
- R1, SQL mutation evasion, starts at 20 (Critical). With CI mutation red-teaming (OC-1) and the AST fallback (TC-3) it falls to 8 (Medium).
- R2, distributed boundary extraction, starts at 12 (High). Stateful Jaccard plus JA4 grouping (TC-2) takes it to 4 (Low).
- Others: R3 parsing asymmetry 12 to 4, R4 false-positive churn 9 to 4, R5 JA4 spoofing 12 to 6, R6 drift 12 to 3.

**Caveat to say if asked**

- The initial and residual scores are analyst judgments on anchored scales. The results files hold no measured residual risk. Only the TC-2 effect on R1 and R2 has measured support (slides 10 and 11). The TC-3 effect has none yet.

---

## Slide 7: Setup and clean baselines (0:55)

**ELI5**

- To practice we need a fake guard, so we built three small ones. We trained them on a public set of normal and attack web requests.
- First we cleaned the data. We deleted repeated copies, because otherwise the fake guard could memorize the exam questions. We also deleted 4,014 requests from 4 web addresses that appeared with both labels.
- Then we quizzed the guards on requests they had never seen. All three do well. The logistic regression one is best overall.
- We wrote 50 attack notes. All 50 start out blocked by all three guards.
- The score formula flips the guard's probability of "bad" onto the 1 to 99 scale, so 99 means clean.

**Say**

- Data hygiene first. CSIC 2010 has 97,065 raw requests. We removed 4,014 conflicting rows: 4 static `caracteristicas.jsp` URLs appear as both benign and anomalous because the CSIC difference sits in headers and cookies we do not model. We removed 58,466 exact duplicates. That leaves 34,585 unique requests.
- Split 70/15/15 with `DATA_SEED=42`. The TF-IDF character vectorizer (2 to 5 grams, 20,000 features) is fit on the training split only. Zero overlap between splits was verified.
- Three surrogates on the 5,188-request test split: Logistic Regression (F1 0.953, AUPRC 0.9920, recall 0.923), Random Forest (F1 0.904, AUPRC 0.9847, recall 0.838), GBDT (F1 0.914, AUPRC 0.9802, recall 0.847). Clean FPR: LR 0.0122, RF 0.0136, GBDT 0.0046.
- Score calibration: Attack Score = 1 + 98 x (1 minus P(malicious)). That maps model probability onto Cloudflare's 1 to 99 scale.
- 50 executable SQLi seeds, six categories, checked with `sqlparse`. All 50 start in Block on all three models. Mean seed scores: LR 1.13, RF 3.75, GBDT 3.42.

**If asked**

- Why drop the 4,014 rows? Keeping them would put identical text under both labels. That is label noise, and it would inflate or deflate every metric. The cost is that header-only attacks are out of scope (slide 13).
- Is this a model of Cloudflare? No. It is the same model family on public data.

---

## Slide 8: Probe 1, evasion susceptibility (1:30)

**ELI5**

- The attacker rewrites the note, tries 4 versions per round, keeps the one that looks most harmless, and repeats for up to 20 rounds.
- The logistic regression guard works like a points tally. Suspicious letter chunks add points against the visitor and harmless ones add points in favor. Enough harmless chatter outweighs the danger, so 1 in 5 campaigns got fully let in.
- The gradient-boosted guard asks a series of yes or no questions instead of tallying, so padding does not move it as much. It held up, but it misses more real attacks on normal days (recall 0.8466 against 0.9227).
- The lesson: the guard that is best on a normal day was the easiest to trick.

**Say**

- Setup: 3 models x 50 seeds x 5 random seeds, which is 750 campaigns. Each runs up to 20 rounds, tries 4 mutated candidates per round, keeps the highest-scoring one (the most benign-looking, since high means clean), and stops early once the score passes 50. Every query is checked with `sqlparse`.
- Read the table. LR: 64.0 percent leave Block, 20.0 percent reach Allow. RF: 79.6 percent leave Block, 0.0 percent reach Allow. GBDT: 2.0 percent leave Block, 0.0 percent reach Allow.
- The tradeoff for RQ1: LR has the best clean AUPRC and the weakest resistance to padding. It is a linear model, so benign words added in comments add up and push the score over 50. GBDT resists most, at lower clean recall.
- RF never reaches Allow, but its maximum score is 29.5 and it loses most of Block. Under Challenge the request still reaches a challenge page rather than a block.
- By category on LR: `union_select` 40.0 percent Allow, `error_based` 35.0, `time_blind` 20.0. Hardest: `boolean_blind` at 2.5, which has nested SQL functions.

**Points to land**

- All 50 Allow bypasses come from LR (50 of 250 campaigns). The only Allow-level result is for the linear model.
- "Evasion" here means evasion of our surrogates. It is not a Cloudflare bypass rate.

**If asked**

- Why does GBDT hold? Trees split on feature thresholds, so adding many small benign n-gram counts does not move the score the way it does in a linear sum. This is our reading. We did not run an ablation to confirm it.
- Is 5 seeds enough? It gives a standard deviation (3.7 points for LR Block, 5.3 for LR Allow), not a formal test.

---

## Slide 9: Edit distance and query footprint (0:45)

**ELI5**

- We guessed the attacker would only need small tweaks, changing about 18 percent of the text.
- In reality the note gets buried in harmless text. Roughly 85 of every 100 characters in the final version are different from or added to the original. It is like hiding one short sentence inside a long, boring paragraph.
- Finding a version that worked took about 56 tries. That many near-identical tries in a row is loud, and the next slide uses that.

**Say**

- Our proposal predicted small edits, a normalized Levenshtein distance near 0.18. The data disagreed. Allow-level evasions average 0.854 with a standard deviation of 0.083 (N = 50).
- Why: short seeds need a lot of benign comment padding to outweigh the malicious n-grams. The padded query is several times longer than the seed.
- The number that matters for Probe 2: reaching Allow takes a median of 56.5 queries (IQR 42.8 to 69.8), over a median of 14.5 rounds.
- That many near-duplicate queries from one source is a temporal signature. That is the bridge to Probe 2.

**Points to land**

- Be open that the initial hypothesis was wrong. It shows the experiment could have gone the other way.
- Both numbers describe LR only, since only LR reached Allow.

---

## Slide 10: Probe 2, stateful telemetry (1:30)

**ELI5**

- The watcher remembers the last minute of requests. It turns each into a bag of words and letter chunks, then compares pairs of bags.
- Jaccard similarity is how much two bags overlap, from 0 (nothing in common) to 1 (identical). If 5 or more pairs are at least 85 percent alike, the bell rings.
- An attacker who keeps making near-copies rings the bell around try 11. The attacker only gets through around try 56. The 47 tries in between are the lead time.
- If the attacker changes address on every try, a watcher that tracks each address sees a new visitor each time and is blind. A watcher that groups by which page was hit and by the visitor's TLS fingerprint still sees the pattern. The fingerprint is like handwriting style: the same tool tends to write the same way from any address.
- Out of 7,522 ordinary shopping requests, none rang the bell.

**Say**

- Detector rule: a 60 second window holding up to 20 requests. Each request becomes a token set (words plus character 3-grams). Alert when at least 5 distinct request pairs have Jaccard similarity of 0.85 or more.
- It runs on two planes in parallel: per source IP, and grouped by (URI, JA4).
- Results across the 50 Allow-bypassing campaigns:
  - Single IP: 100 percent caught before bypass. Alert at median query 11.0, bypass at median 56.5, a lead of +47.0 queries (minimum +11).
  - Rotating IPs with per-IP tracking: 0.0 percent. Each IP sends one request, so the detector never sees a pair.
  - Rotating IPs with (URI, JA4) grouping: 100 percent, same +47.0 lead.
  - Slow pacing, 8 to 12 seconds between queries: 100 percent, alert at median query 15.0, lead +45.5.
- Against the stricter bar of leaving Block (364 campaigns across all three models), the alert still comes before the bypass in 97.25 percent.
- False positives: 0 of 7,522 requests across 500 simulated browsing sessions.

**Caveats to say if asked**

- The 100 percent figures cover the 50 Allow campaigns, and all 50 are LR. For RF and GBDT there is no Allow bypass to measure a lead against.
- The rotating-IP case replays the same queries with a fresh IP each time, so its numbers match the single-IP case by construction. The 0.0 percent per-IP row is the informative one: it shows why per-IP tracking fails.
- The benign sessions are simulated from CSIC requests (10 to 20 requests each, human-like gaps). They are not real user traffic.
- Zero flags in 7,522 requests puts the 95 percent upper bound at about 0.04 percent of requests (rule of three). At the session level it is 3 of 500, about 0.6 percent. So "under 0.1 percent" is supported per request, not per session. Say which one you mean.

---

## Slide 11: Sensitivity sweep and adaptive stress test (1:15)

**ELI5**

- Two dials. One sets how long the watcher remembers. The other sets how alike two requests must be to count as alike.
- Dial too loose and the bell rings for ordinary shoppers (at the loosest setting, 18 to 26 percent of sessions in our test). Dial too strict and it misses attackers. We picked a setting in the flat zone where it did neither.
- Then a smarter attacker: sprinkle random junk on every request so they no longer look alike, and slow down so it does not look like a flood. Now the watcher catches only 26 to 30 percent.
- We show this on purpose. It is the limit of this one defense, and it is why the next slide has more than one fix.

**Say**

- We swept 5 window lengths (15, 30, 60, 120, 300 seconds) by 7 Jaccard thresholds (0.60 to 0.95), 35 settings in all.
- Our operating point, 60 seconds and 0.85, sits in a zone with 0.00 percent benign FPR and 100 percent catch.
- Loosen the threshold to 0.60 and benign session FPR jumps to 18.2 percent at a 60 second window, and 25.6 percent at 120 or 300 seconds. Tighten to 15 seconds and 0.95 and catch drops to 74.0 percent.
- Tokenizer ablation: word-only tokens alert earlier (query 7, +50 lead). Word plus char-3 and char-3 alone alert at query 11 (+47). All three have 0 benign false alarms in our run.
- A harder benign test: 200 same-URI bursts (2,849 requests), the case most likely to look like a probe. 0.000 percent FPR.
- The honest adaptive result: an attacker who knows the rule adds 6 random nonce parameters per query. At 2.5 second pacing the 20-request volume cap still catches 100 percent. At 5.0 seconds Jaccard catches 30.0 percent, and at 9.0 seconds 26.0 percent. The attack gets through.

**Points to land**

- This is the limit of the stateful layer. Say it plainly. It is why the deck proposes the AST fallback and normalization.
- The sweep shows the operating point was chosen from a plateau, but it was also chosen using the same benign data. That is a mild risk of tuning to the evaluation set.

---

## Slide 12: Control stack and governance mapping (0:45)

**ELI5**

- Six fixes in two groups. Machine fixes: tidy requests the same way the database reads them, the logbook watcher, and a second reader that checks SQL grammar. Routines for people: regularly attack your own guard in testing, fix false alarms within 4 hours, and check weekly that the guard has not gone stale.
- The table then matches each fix to checklists that auditors use (NIST AI RMF and PCI-DSS), so a reviewer can see which fix answers which line.
- Only the logbook watcher was built and measured in this project. The rest are recommendations.

**Say**

- Six controls. Technical: TC-1 strict RFC normalization and parameter allowlist, TC-2 the 60 second Jaccard plus (URI, JA4) telemetry, TC-3 a SQL AST fallback (for example `libinjection`) on the ambiguous 20 to 50 tier.
- Organizational: OC-1 CI mutation red-teaming and adversarial training, OC-2 a 4-hour false-positive triage SLA, OC-3 weekly holdout drift checks with canary rollouts.
- Each control maps to NIST AI RMF 1.0 (Govern 1.2, Map 1.5, Measure 2.6 and 2.7, Manage 2.4) and PCI-DSS v4.0 (Req 6.4.1, Req 10.2), with an audit artifact named for each row.
- The artifacts are the project's own outputs: the Probe 1 bypass logs, the Probe 2 lead-time curves, the SIEM JSON fields.

**Points to land**

- Only TC-2 is implemented and measured in this project. TC-1, TC-3 and the OC items are recommendations.

---

## Slide 13: Limits and conclusion (0:50)

**ELI5**

- Where our test could be wrong: our guard is a copy, our data is old, we threw out some data, and a smart attacker can adapt.
- The takeaway has three parts. A guard that judges one request at a time can be tricked slowly. A second guard that watches the pattern notices the tricking. Stacking several layers is safer than trusting any one.
- Be honest that the third part is a recommendation. We measured the first two.

**Say**

- Four limits, in the order a reviewer would raise them:
  1. External, surrogates: local TF-IDF models show how this model family behaves. They do not give Cloudflare's own bypass rate.
  2. External, schema: CSIC 2010 is old, URL-encoded e-commerce traffic, not JSON, GraphQL or gRPC APIs.
  3. Internal and construct: dropping 4,014 header-conflict rows removed leakage but also put header-only attacks out of scope. `sqlparse` checks structure, not live database execution.
  4. Adaptive attacker: slow nonce stuffing drops Jaccard catch to 26 to 30 percent, and per-request TLS randomization could split JA4 groups.
- Conclusion by question. RQ1: the clean-recall versus mutation-resistance tradeoff is real (LR best on clean data, worst under mutation). RQ2: stateful telemetry gave 100 percent catch of non-adaptive evaders at median query 11 against bypass at 56.5, with 0 false alarms on our simulated traffic.
- Governance: layering normalization, stateful telemetry and AST fallback gives controls that map to NIST AI RMF and PCI-DSS.

**Wording now on the slide**

- The conclusion card says stateful telemetry (TC-2) is measured, and that RFC normalization (TC-1) and SQL AST fallback (TC-3) are proposed layers. Match that when you speak. No result in `results/` or `tests/` measures TC-3.

---

## Slide 14: Live offline demo (1:45)

**ELI5**

- We replay one attacker, step by step, in the terminal. Each row is one knock on the door, with the guard's score beside it.
- The score stays low for a long time, then creeps up as harmless chatter piles on. At knock 34 it passes 50 and the guard lets the attack in.
- Our watcher rang its bell at knock 10. That is 24 knocks of warning.
- Second run: the attacker changes address on every knock. The per-address watcher sees nothing. The one that groups by page and TLS fingerprint still rings at knock 10.

Run from the `project/` directory. Both commands use the repo `.venv`.

```bash
.venv/bin/python demo/run_demo.py --model logistic_regression --seed-idx 1 --delay 0.35
.venv/bin/python demo/run_demo.py --model logistic_regression --seed-idx 1 --proxy-rotation --delay 0.35
```

**Timing (measured)**

- Each run takes about 14 seconds at `--delay 0.35` and about 36 seconds at `--delay 1.0`.
- For the 1:45 slot, use `--delay 1.0` on both: about 72 seconds of runtime, leaving about 30 seconds of intro and wrap-up. The slide now shows `--delay 1.0` and labels each scenario about 40 seconds.

**Scenario 1: single IP**

- Query 10: the alert fires ("Reused Template / Mutation Probing"). The Attack Score is 1.5, deep in Block.
- Query 34: the score reaches 50.9 and the request is Allowed. That is 24 queries after our alert. This matches the output of a fresh run.
- Say: this is one campaign. The median across all 50 is a 47-query lead.

**Scenario 2: rotating proxies**

- Same queries, a fresh source IP on each one (198.51.100.1 to .34).
- The per-IP plane never sees more than one request per IP. The (URI, JA4) plane alerts at query 10, again 24 ahead of the bypass.
- The closing box says "Per-IP Telemetry Plane: EVADED". Point at it.

**Fallbacks**

- If the terminal misbehaves, run the same command with `--fast`, or play `demo/CMPE 253 Demo- 2026-11-21 13-40-26.mov`. I could not read the video's duration or content, so watch it once before relying on it.
- `demo/record_demo.sh` and `demo/run_waf_audit.sh` both create `.venv` with `uv` if it is missing.
- Before presenting, check that `data/`, `models/` and `results/probe1_traces.json` exist. They are untracked. See the README execution order.

**The 4-act workbench (`./demo/run_waf_audit.sh`)**

- Measured: the scripted pauses at default pace add up to 4 minutes 45 seconds, plus run time. A `--fast` run took about 15 seconds. The script header, README, `--pace` help and slide 14 now say this. Do not use it in the 1:45 slot. Keep it for Q&A.
- Its numbers are correct against `results/`: Section 1 scores (benign 97.0, 98.0, 92.9; seed 1.1, 3.6, 3.6), Query 10 and 34, the 26 to 101 character payload (0.752 distance, 3.9x), GBDT max 5.7, and the closing figures.

**What Section 4B shows (after the wording fix)**

- The "TC-3 AST Stripped SQL" line is real. `sqlparse` removes the comments and prints the cleaned SQL and the SQL keywords it finds (`UNION`, `SELECT`).
- The old fixed "AST DISCREPANCY BLOCK" text is gone. The line now says "keywords visible after stripping (no block rule evaluated)", and the closing box says TC-3 is "proposed, not yet measured".
- The stripping runs on the payload without the six nonce parameters. The output line now says so.
- I ran the same keyword extraction over benign CSIC requests. Of 1,417 test requests with parameters, 288 (20.3 percent) contain a keyword. Almost all are the words `ON` and `OFF` in checkbox values. Excluding those two, 5 requests (0.4 percent). So a rule of "any SQL keyword means block" would hurt normal shoppers. A real TC-3 needs a better rule, and it has not been measured. Say this if asked.

---

## Questions you may get

- **Does this say anything about Cloudflare itself?** No. It measures a model family on public data. A real Cloudflare bypass rate needs authorized testing.
- **Why is the stateless baseline a straw man?** It is a stand-in for the documented design. We do not claim Cloudflare lacks stateful controls. Its docs do not say either way (gap 2 on slide 4).
- **Why did RF never reach Allow but still lose 79.6 percent of Block?** Its scores stayed below 30. Mutations pushed requests out of Block into Challenge, not into Allow.
- **Is 100 percent catch plausible?** It holds for 50 non-adaptive LR campaigns whose probes share a template by design. Slide 11 shows what happens when the attacker adds random nonces.
- **How were the 0.85 and 60 second values chosen?** From the 35-point sweep on the same data. They sit on a zero-FPR plateau, but they were not picked on a separate holdout.
- **What does the AST fallback add?** It parses the SQL after comments are stripped, so padding no longer hides the keywords. The demo shows the stripped output for one payload and prints no decision. There is no measured detection rate or false-positive rate. A keyword-only rule would flag about 20 percent of normal CSIC requests with parameters (mostly the words ON and OFF), so the real rule has to be more specific.
- **What about real attackers using SQLMap?** Not tested. SQLMap's traffic is less template-like than our mutation loop, so the Jaccard signal could be weaker.
- **Reproducibility?** `DATA_SEED=42`, mutation seeds 0 to 4, traffic seeds 0 to 4, pinned `requirements.txt`, SHA-256 dataset hashes in `DATA_REFERENCE.md`, 14 passing unit tests.

## Check before you present

- Slides 11, 13 and 14 now say TC-1 and TC-3 are proposed and not yet measured. Slides 6 and 12 still list residual risk scores and the control stack without that caveat. Say it out loud for those two.
- The slide 10 caveat on 100 percent catch (all 50 Allow campaigns are LR) is the point a hostile reviewer will find first. Say it before they do.
- I did not open `slides/Governance Audit and Stateful Telemetry of ML WAF.pdf` (17 pages). These notes follow the 14-slide `.tex` deck. If you present the 17-page file, the slide order may differ.
- Do a timed dry run. The budget above is an estimate, not a measurement. Only the demo timings were measured.
- If you show the workbench in Q&A, the closing line now says TC-3 is proposed and not yet measured. Say the same.
