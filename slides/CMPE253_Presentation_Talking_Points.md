# CMPE 253 Presentation: Speaker Notes

Deck: `slides/Governance Audit and Stateful Telemetry of ML WAF.pdf` (18 slides). Presenter: Pramod Yadav. Target length: 12 to 15 minutes. The estimate below is 15:55.

Each slide has three parts. **Say** is a script written the way you would speak it, so read it aloud as written. **ELI5** is the same idea in everyday terms. **Show it this way** is an easier way to get the point across, such as a gesture, a whiteboard sketch, or one sentence to say before you move on. These notes follow the text on the slides and the files in `results/`. They do not describe the charts.

## Elevator pitch

**One line:** I tried to trick a stand-in for a firewall, and I built a way to catch the trying.

**30 seconds (about 83 words)**

Machine learning firewalls score each web request, and an attacker can pad a SQL injection with harmless comments until the score lets it through. I audited that design offline, using stand-in models I trained locally, and the best-scoring one was fooled in one of every five campaigns. Finding the padding takes about 56 near-identical queries, though. A detector that watches the last minute of traffic raised an alert around query 11, roughly 47 queries early, with no false alarms on my test traffic.

**60 seconds (about 149 words)**

Cloudflare scores every web request from 1 to 99 using patterns of characters, and that score decides whether to block, challenge, or allow it. My project audits that design offline, without touching Cloudflare, using three stand-in models of this kind, trained by me on a public dataset. An attacker can pad a SQL injection with harmless comment text until the score passes 50. On my logistic regression model that worked in 20 percent of campaigns, and the random forest lost 79.6 percent of its blocks. The search itself took a median of 56.5 near-identical queries. A detector that compares the last 60 seconds of requests, grouped by page and TLS fingerprint, alerted around query 11, about 47 queries early, and flagged none of my simulated normal traffic. A patient attacker who adds random junk defeats that detector, so I propose two more layers, and I did not measure them.

**ELI5 version for a non-technical listener**

A website has a robot guard that gives every visitor a score. I built my own stand-in for that guard, found that a clever visitor can bury a dangerous note in friendly chatter to get a good score, and then built a watcher that notices when the same visitor keeps trying slightly different notes. The watcher usually speaks up long before the visitor gets in, but a very patient visitor can still fool it.

## Time budget

| Slide | Topic | Time | Running total |
| :--- | :--- | :--- | :--- |
| 1 | Title | 0:40 | 0:40 |
| 2 | Agenda | 0:15 | 0:55 |
| 3 | Problem and background | 1:05 | 2:00 |
| 4 | System architecture | 0:50 | 2:50 |
| 5 | Scope and research questions | 0:50 | 3:40 |
| 6 | Dataset hygiene | 0:45 | 4:25 |
| 7 | Surrogates and probe design | 1:10 | 5:35 |
| 8 | MITRE ATLAS threat mapping | 0:40 | 6:15 |
| 9 | Clean baselines | 0:40 | 6:55 |
| 10 | Probe 1 mutation results | 1:15 | 8:10 |
| 11 | Probe 1 edit distance and query cost | 0:45 | 8:55 |
| 12 | Probe 2 stateful telemetry | 1:05 | 10:00 |
| 13 | Sensitivity sweep and adaptive limit | 1:00 | 11:00 |
| 14 | Risk map | 0:45 | 11:45 |
| 15 | Control stack | 0:45 | 12:30 |
| 16 | Validity and conclusions | 0:50 | 13:20 |
| 17 | Live demo (two runs at `--delay 1.0`, about 72 s of runtime) | 2:05 | 15:25 |
| 18 | Closing | 0:30 | 15:55 |

To reach 12 minutes, give slides 4, 6, 8, 14 and 15 one or two sentences each and run only the first demo scenario. If you are running long, the same cuts work. Protect slides 10, 12 and 13, because they hold the results.

---

## Slide 1: Title (0:40)

**Say**

Good morning, everyone. I'm Pramod Yadav. In my day job, I lead Cortex, a cybersecurity platform at Palo Alto Networks. That work got me asking a question. Can defenders spot an attack by looking at the pattern across requests, instead of judging each request on its own? This project is my answer for one case. I looked at a machine learning firewall, the kind Cloudflare uses, and I tested it offline. One note first. This is my own coursework, with public data and models I trained myself. It uses no Palo Alto Networks data or products.

**ELI5**

A website has a robot guard at the door that gives every visitor a score. I tried to trick a stand-in guard that I built myself, on my own laptop, and I built a second watcher that notices when someone keeps trying.

**Show it this way**

Leave the title up and say it in one breath: "I tried to trick a stand-in for a firewall, and I built a way to catch the trying."


**Likely questions**

**Q1. Is this an attack on Cloudflare?**

No. I never sent a request to Cloudflare. The experiments use the public CSIC 2010 dataset and models I trained locally, so the results describe that model family and not Cloudflare's own bypass rate.

**Q2. Is this related to your work at Palo Alto Networks, or does Cortex do this?**

This is independent coursework. It uses public data and models I trained locally, and no Palo Alto Networks data, code, or product. I am not making any claim about how any vendor's product behaves, including ours, so I can't say whether a given product does something like this.

**Q3. Why call it a governance audit?**

Besides the experiments, the project maps threats to MITRE ATLAS, scores risks, and ties each control to NIST AI RMF 1.0 and PCI-DSS v4.0 lines. That mapping is the part an auditor would ask for.

---

## Slide 2: Agenda (0:15)

**Say**

Here's the plan. First, the problem and how I set up the experiments. Then the results, the risks, and my recommendations. I'll finish with a short live demo.

**ELI5**

The first half is what we are testing and how we set it up. The second half is what happened and what to do about it.

**Show it this way**

Say "setup, then results, then a demo" and move on. Do not read the agenda boxes.


**Likely questions**

**Q1. What is the single claim of the talk?**

A score that judges one request at a time can be tricked slowly, and a detector that watches the pattern can notice the slow tricking before it succeeds, up to limits I measured.

**Q2. Which parts are measured and which are proposed?**

Measured: the clean baselines, Probe 1, Probe 2 and the sensitivity sweep. Proposed and not measured: TC-1, TC-3, and the organizational controls OC-1 to OC-3.

---

## Slide 3: Problem and background (1:05)

**Say**

Let me start with the problem. A web firewall sits in front of a website and decides which requests get in. One attack it has to stop is SQL injection. That's when someone types database commands into a form, and the site's database runs them. Older firewalls use fixed rules, and attackers dodge those by rewriting the attack. So newer firewalls, like Cloudflare's, use machine learning. They give each request a score from 1 to 99, and anything above 50 gets through. That creates a new weakness. An attacker can pad the attack with harmless comment text. The score creeps past 50, and the database still runs the attack. Earlier research showed it works. So I asked two questions. How badly does padding fool this kind of model? And since finding the right padding takes many tries, can a defender spot the tries before one works? I can't just look up the answers. Cloudflare's documents leave three things unclear, listed on the right.

**ELI5**

A guard at the door gives each visitor a friendliness score and lets in anyone above 50. A burglar finds that wrapping a dangerous note in lots of friendly chatter raises the score, so the guard waves them in. The problem I am solving is how much chatter it takes to fool the guard, and whether someone watching the door can notice the same visitor coming back again and again with slightly different notes. I also cannot see inside the real guard, so three questions about it stay unanswered.

**Show it this way**

Before you speak, write the problem on the board as one question: "Can a firewall be talked into letting an attack through, and can we see someone trying?" Then write one short dangerous sentence, add three harmless sentences around it, and ask the room whether it still looks dangerous. Point to the four protected assets on the slide instead of reading them: the database, availability, the classifier's decisions, and the security team's alert data.


**Likely questions**

**Q1. What is SQL injection, and why is it dangerous?**

It is an attack where input meant to be data, such as text in a search box, contains database commands, and the application passes it to the database unchecked. The database then runs the attacker's commands, which can expose or change stored data. That is why the database is the first protected asset on the slide.

**Q2. Why not just add more rules to the old firewall?**

Fixed rules match known forms of an attack, and an attacker can rewrite the same attack in many ways, such as changing spacing, letter case or adding comments. That is the weakness the slide names. I did not test a rule-based fix, so I cannot give a number for how far more rules would get.

**Q3. Why can't the vendor train the model on padded examples to fix this?**

Slide 15 proposes something close to that. OC-1 is a CI gate that red-teams the model with mutations and runs ModSec-AdvLearn style adversarial training, and I did not test it. An attacker can change the padding, so I would expect training to raise the attacker's cost without removing the problem, but that is my expectation and not a result.

**Q4. Why does harmless comment text lower the score?**

The model counts short character patterns. The malicious patterns stay in the request, but a pile of harmless patterns around them shifts the balance. In a linear model like logistic regression the evidence adds up, so the harmless side can outvote the dangerous side.

**Q5. Does the padded SQL still work?**

The SQL parser accepted every mutated query, 100 percent, but that checks structure only. I did not run the queries against a live database, and I list that as a limit.

**Q6. Is this only about SQL injection?**

Yes. Other attack classes, such as cross-site scripting, are out of scope and untested.

---

## Slide 4: System architecture (0:50)

**Say**

Now, where does all of this sit? This diagram is the firewall pipeline I looked at. A request comes in. It gets cleaned up, then chopped into short runs of characters. The model scores it. Then a gate acts on the score. Below 20, it's blocked. From 20 to 50, the visitor gets a challenge. Above 50, it's allowed. The bottom row is what I added. Three layers keep a rolling 60 second window of requests and compare them to each other. They also link requests across different IP addresses. A fourth layer sends the uncertain scores, from 20 to 50, to a second check that reads the SQL itself. I built and measured the first three layers. The fourth one is only a proposal.

**ELI5**

Think of airport security. A scanner gives every bag a number, and a gate acts on that number. Our addition is a watcher in a booth who notices when the same person keeps coming back with slightly different bags.

**Show it this way**

Use two hand gestures. Point to the top row and say "this exists". Point to the bottom row and say "this is what I add".


**Likely questions**

**Q1. Which layers did you build?**

Layers 5A to 5C: the rolling window, Jaccard similarity, and URI plus JA4 grouping. Layer 5D, the SQL parser fallback, is a proposal.

**Q2. Why not just raise the block threshold?**

A higher threshold would block more normal traffic. I did not test changing thresholds, so I have no number, but false-positive churn is risk R4 in the register.

**Q3. Where would this sit in a real deployment, and what would it cost?**

Next to the decision gateway, reading the same request stream. I did not measure latency or compute cost, so I cannot say what it would add.

---

## Slide 5: Scope and research questions (0:50)

**Say**

So what did I set out to do? First, the ground rules. Everything is offline. I used Cloudflare's public documents, a public dataset called CSIC 2010, and models I trained myself. I never sent a single request to Cloudflare. Then, two research questions. Question one. When an attacker rewrites a SQL attack so it still works, how often does it slip out of the block zone, which is a score under 20? And how often does it get all the way into the allow zone, over 50? Question two. Can a watcher that compares recent requests catch the probing before the attack gets through, while flagging fewer than one in a thousand normal requests? Both have numbers attached, so both could have failed.

**ELI5**

The first question is "can they get in?" The second is "can we see them coming, without bothering ordinary shoppers?"

**Show it this way**

Put the two questions on your fingers: one finger for "can they get in", two for "can we see them coming". You will reuse the same two fingers on slides 10, 12 and 18.


**Likely questions**

**Q1. Why a 0.1 percent false-positive target?**

It is the threshold I set in RQ2 in the report, so that normal shoppers are rarely flagged. I did not derive it from a standard. Per request my result supports it. Per session, zero flags in 500 sessions only bounds the rate near 0.6 percent.

**Q2. What does black-box mean here?**

The attacker cannot see the model's weights and learns only from how the firewall responds. My simulation gives the attacker slightly more than that, which I explain on slide 7.

**Q3. Why only offline?**

Probing a live production firewall without authorization is not acceptable, and the course scope rules it out.

---

## Slide 6: Dataset hygiene (0:45)

**Say**

Before I ran any attacks, I had to clean the data. The dataset starts with about 97,000 requests. First, I removed about 4,000 that were confusing. They come from four pages that show up as both normal and attack, because the difference is hidden in headers my models can't see. Then I removed about 58,500 exact duplicates. That's roughly 62,500 records gone. What's left is 34,585 unique requests. I split them 70, 15, and 15 percent, with a fixed random seed of 42, and I checked that nothing overlaps between the splits. I also wrote 50 SQL injection examples. All 50 start out blocked by all three models.

**ELI5**

Before a practice test you remove repeated questions, or the student just memorizes the answers. You also remove any question that carries two different answer keys, because the grader cannot score it fairly.

**Show it this way**

Read the table as a funnel: 97 thousand, minus two bites, ends at 34 thousand. Say each subtraction out loud and skip the other columns.


**Likely questions**

**Q1. Why remove the 4,014 conflicting rows instead of keeping them?**

Those four static pages appear under both labels because the CSIC difference sits in headers and cookies my models do not read, so the same text would carry two answers. Removing them avoids label noise. The cost is that header-only attacks are out of scope.

**Q2. Could deduplication make the models look better or worse?**

It removes exact copies between training and test, so it should lower any inflated score. Scores are still high, and I expect that reflects how regular CSIC 2010 traffic is, though I did not test that.

**Q3. Where do the 50 seeds come from?**

They were curated for this project across six attack categories and checked with the SQL parser. They are saved in `data/sqli_seeds_50.json`.

---

## Slide 7: Surrogates and probe design (1:10)

**Say**

This slide shows how I built the experiment. Don't worry about the small print. There are three stages, left to right. Stage one is the target. Cloudflare's real model is hidden, and I can't test it. So I built my own stand-ins. Experts call them surrogates. I trained three models on a public set of normal and attack web requests. Each one reads a request and gives it a score from 1 to 99, the same scale Cloudflare uses. Stage two is the attacker. It's a script that takes a SQL injection and rewrites it. Each round, it makes four new versions, scores them, and keeps the best one. It repeats that for up to 20 rounds. I ran this on 50 different attacks, five times each, against all three models. That's 750 attack runs. Stage three is the defender. It watches the last minute of traffic. If five or more pairs of requests are nearly identical, it sounds an alarm. The next slides show what that looks like.

**ELI5**

First I built three stand-in guards of my own. Then a pretend attacker rewrote a dangerous note again and again, keeping whichever version scored best. Then a watcher compared the recent notes to see whether they looked alike.

**Show it this way**

Draw three boxes on the board in a row: target, attacker, defender. Put an arrow from the attacker to the target, and an eye on the defender watching the arrow. Tell the room to ignore the small print on the slide, then say one sentence per box. The numbers on the slide only matter in one place: 50 attacks times 5 runs times 3 models is 750.


**Likely questions**

**Q1. What is a surrogate, and why not test Cloudflare directly?**

A surrogate is a stand-in model. Cloudflare's real model is hidden, and testing it without permission is not acceptable, so I trained my own models to do the same kind of job: read a web request and give it a score from 1 to 99. I trained them on a public dataset of normal and attack requests and attacked them offline. I never saw or copied Cloudflare's model.

**Q2. Are your three models real firewalls?**

No. They are only the scoring part, with no network, blocking or rules around them. I apply the same cutoffs to their scores: under 20 blocks, 20 to 50 challenges, over 50 allows. They show how a model of this kind responds to padding. They do not show how Cloudflare's does.

**Q3. Why should results about your models say anything about Cloudflare?**

They may point the same direction, because the documents I cite describe Cloudflare's score as coming from character patterns, but I did not test that and the real rates will differ. That is why slide 16 lists it as the first limit.

**Q4. What do the terms on the slide mean: TF-IDF, L2 LR, RF, GBDT, deque?**

TF-IDF is how a request becomes numbers: it counts short runs of characters and gives more weight to unusual ones. L2 LR is logistic regression, a simple model that adds up evidence for and against. RF is a random forest and GBDT is gradient boosted trees, two models made of many small decision trees. A deque is just the rolling list of recent requests that the defender keeps. You can say "my three models and a rolling list" and skip the labels.

**Q5. What do "word_and_char3" and "J >= 0.85" mean?**

Word_and_char3 means each request is turned into its words plus every run of three characters. J is the overlap score between two requests, from 0 for nothing shared to 1 for identical, and 0.85 means they share at least 85 percent. The cap of 20 means the defender remembers at most 20 requests at a time.

**Q6. What is JA4?**

A fingerprint of how a client sets up its encrypted connection. Requests from the same tool tend to share it even when the IP address changes. That is why grouping by page plus JA4 still links an attacker who rotates addresses.

**Q7. Why these three models?**

They cover a linear model and two tree ensembles, so I can compare model families. They are stand-ins, and I do not claim any of them matches Cloudflare's model.

**Q8. How does the simulated attacker pick its next query?**

Each round it makes 4 mutated candidates, scores them with the model, and keeps the highest-scoring one. That uses the numeric score, which a real attacker would not see from a block page, so my attacker is stronger than a decision-only attacker and the query counts are likely lower than that attacker would need.

**Q9. Do the results depend on the 4 candidates per round?**

Yes. In a run I did with 2 candidates per round, logistic regression's block bypass was 33.6 percent and its allow bypass 4.8 percent, against 64.0 and 20.0 percent at 4. The reported numbers are for 4, and they are not a fixed property of the models.

---

## Slide 8: MITRE ATLAS threat mapping (0:40)

**Say**

Next, a quick map of the threats. I used MITRE ATLAS, a public catalog of ways attackers target AI systems. It gives each threat a standard name. I found three attack paths. Path one is the one we've been talking about. Rewrite a SQL attack to get a better score. It threatens the database and the model's decisions. Path two is probing from many IP addresses to learn where the model draws its line. Path three is sending oddly packed requests to slow the firewall down. I tested paths one and two. Path three comes from documentation only. I didn't test it.

**ELI5**

ATLAS is a field guide with names for the ways people attack AI systems. Path 1 disguises the dangerous note. Path 2 knocks many times from many addresses to learn where the guard's line is. Path 3 sends oddly packed requests to slow the guard down.

**Show it this way**

Say "tested, tested, not tested" while you touch the three rows in order. The audience then knows exactly what the later evidence covers.


**Likely questions**

**Q1. What is MITRE ATLAS?**

A public knowledge base of attack techniques against AI systems. I used it so each threat has a standard name and a place in the report.

**Q2. Why is path 3 not tested?**

It needs a real edge parser and multipart handling, which I do not have offline. It is mapped from documentation and covered by the proposed control TC-1.

**Q3. Are the technique IDs correct?**

They match the project report, which names AML.T0035 as ML Artifact Manipulation. I could not re-verify them against atlas.mitre.org, because the one page I tried returned a 404, so check the IDs and names there before presenting.

**Q4. Why does path 2 involve rotating IP addresses?**

Because an attacker who wants to learn where the model draws its line needs many probes, and rotating addresses spreads them out so a per-IP limit does not see them. That is the case slide 12 tests.

---

## Slide 9: Clean baselines (0:40)

**Say**

Before I attack anything, a sanity check. Do my stand-in models work on normal traffic? I tested them on 5,188 requests they had never seen. They do. Out of every 100 real attacks, they catch between 84 and 92. And they wrongly flag only about 1 in 100 normal requests. The slide calls this 0.98 to 0.99 out of 1.0. Just read that as very good. I also tried my 50 attack examples, unchanged. All three models blocked all 50. So every attack starts out blocked. Now let's see how far padding gets it.

**ELI5**

Before testing whether a guard can be tricked, check that it does its normal job. Out of 100 bad visitors, it stops about 90. And it bothers only about 1 in 100 good visitors.

**Show it this way**

Skip the charts. Put two plain numbers on the board: "out of 100 attacks, about 90 get caught" and "out of 100 normal requests, about 1 gets wrongly flagged". Say the first model catches the most attacks, the third bothers the fewest normal requests, and you will come back to that.


**Likely questions**

**Q1. What do recall, false positive rate, and AUPRC mean?**

Recall is the share of real attacks caught. False positive rate is the share of normal requests wrongly flagged. AUPRC is one score out of 1.0 that summarizes catching attacks without flagging normal traffic, across every cutoff, and higher is better. Exact test numbers, in the order recall, false positive rate, AUPRC: logistic regression 0.9227, 0.0122, 0.9920. Random forest 0.8378, 0.0136, 0.9847. Gradient boosted trees 0.8466, 0.0046, 0.9802.

**Q2. Why report AUPRC and not accuracy?**

About 46 percent of test requests are attacks, and AUPRC summarizes the precision and recall tradeoff across thresholds. I also give recall and false positive rate, which are what the firewall tiers act on.

**Q3. Are 0.98 to 0.99 scores suspiciously high?**

They are high. I removed duplicates and conflicts and kept the splits disjoint, so this is not leakage. I expect it reflects how regular CSIC 2010 traffic is, and it will not carry over to modern traffic.

**Q4. Why does the best clean model lose the most under attack?**

Accuracy on clean data and resistance to padding are different properties. Logistic regression's additive scoring separates clean traffic well, and it is also the easiest to outvote with padding.

---

## Slide 10: Probe 1 mutation results (1:15)

**Say**

Let me walk you through this picture. Both charts share the bottom axis. It's the attack round, from 0 to 20. Each round, the attacker rewrites the attack once more. The left chart counts how many attacks have escaped so far. Dashed lines mean escaped the blocked zone. Solid lines mean fully let in. The blue dashed line is logistic regression. It climbs to 64. That's the big number on the left. Its solid line climbs to 20. That's one in five. The orange dashed line is the random forest. It climbs to almost 80, but its solid line never leaves zero. Green is gradient boosted trees. It barely moves. Now the right chart. It shows the average score. Above the dotted line at 50, the attack is let in. Below the pink line at 20, it's blocked. Orange hugs the pink line. It loses blocks, but never gets let in. Blue drifts up to about 30. Green stays under 10. The average stays under 50, but a fifth of the logistic regression runs still got through. One caution. These are my stand-in models, not Cloudflare.

**ELI5**

Imagine three guards and a line of attackers. Each round, every attacker adds one more disguise. The left chart counts how many have slipped past each guard so far. The right chart shows how friendly the average disguise looks. A friendlier disguise means a higher score. Two guards can be fooled. One of them can only be pushed into asking a puzzle, never fully fooled. The third mostly holds.

**Show it this way**

Use the slide itself, and keep one finger on it. Point at the bottom axis and say "round by round". On the left chart, trace the three dashed lines and say "got out of blocked", then trace the solid blue line and say "got all the way in". Tap the end of the blue dashed line for 64 and the end of the orange dashed line for almost 80. These are the two big numbers at the top of the slide. Then move to the right chart, point at the pink line and the dotted line, and call them "the two cutoffs". Keep your finger on the cutoffs while you say where each colored line ends.


**Likely questions**

**Q1. Why do the lines on the left only go up?**

The left chart is cumulative. A campaign counts as escaped from the first round it crosses the line, and it stays counted. So each line can only rise or stay flat.

**Q2. If the average score never reaches 50, how can a fifth of the runs be let in?**

The right chart is an average across all 250 runs per model, and most runs score low. Logistic regression's average ends near 30, but the 50 runs that got through scored above 50, and the highest reached 63.3. The average hides those individual runs.

**Q3. The random forest has the bigger number, 79.6. Is it worse than logistic regression?**

It loses more blocks, but its scores stay close to the cutoff. Its highest score was 29.5, so none were ever let in. Logistic regression lost fewer blocks, but 50 runs went all the way to let in. Which is worse depends on whether a challenge page counts as enough protection.

**Q4. What exactly counts as escaping the blocked zone, or as let in?**

A campaign counts as escaping the blocked zone when any of its rewritten attacks scores 20 or higher. It counts as let in when any scores above 50. Each model had 250 campaigns, which is 50 attacks run 5 times. The highest scores reached were 63.3 for logistic regression, 29.5 for random forest and 36.4 for gradient boosted trees.

**Q5. Why did only logistic regression reach allow?**

Its score adds up evidence linearly, so enough harmless padding can push it past 50. Random forest scores topped out at 29.5 and boosted trees at 36.4 across all campaigns. I did not run an ablation, so the linear-versus-tree explanation is my reading.

**Q6. Random forest never reached allow. Why does losing 79.6 percent of blocks matter?**

A request that leaves the block tier is challenged instead of blocked, and a challenge is weaker enforcement than a block. It is a real loss of protection even though the request is not allowed outright.

**Q7. Is five runs enough?**

It gives a spread, 3.7 points for logistic regression block bypass and 5.3 for allow, but it is not a formal test. The 750 campaigns come from only 50 seeds.

**Q8. Would a real attacker do better?**

Possibly. I used six mutation operators in the style of WAF-A-MoLE, not SQLMap or an adaptive learner, so these numbers are for that attacker.

---

## Slide 11: Probe 1 edit distance and query cost (0:45)

**Say**

So how hard was it to fool the model? I expected small changes to be enough. I predicted the attacker would change about 18 percent of the text. I was wrong. On average, about 85 percent of the final text was different from the original. The attacker had to bury the attack in padding. It also took time. It took a median of about 56 queries to find a version that got through. That's around 14 rounds. And remember, those were 56 near-identical requests. That's loud, and a defender can see it. The next slide uses exactly that. These numbers are for logistic regression, because it was the only model that reached allow.

**ELI5**

I guessed the attacker would change about 18 characters out of every 100. In fact roughly 85 out of 100 end up different or added. It is like hiding one short sentence inside a long, boring paragraph, and it took about 56 tries to find the right amount of boring.

**Show it this way**

Use the demo payload as the example. The original injection is 26 characters, and the bypass that the demo reaches at query 34 is 101 characters, almost four times longer. Say "same attack, four times the length".


**Likely questions**

**Q1. Why was the 0.18 prediction wrong?**

I assumed small edits would be enough. The model needed a lot of harmless padding to outweigh the malicious patterns, so the final queries are mostly padding.

**Q2. How is normalized edit distance computed?**

It is the edit distance between the seed and the final query, divided by the length of the longer string. A value of 0.854 means roughly 85 characters in 100 differ.

**Q3. Is 56.5 queries realistic against a live site?**

I cannot say. My simulated attacker faces no rate limit and sees the numeric score. A live site might throttle or give less feedback, which would change the count.

---

## Slide 12: Probe 2 stateful telemetry (1:05)

**Say**

So, can a defender see this coming? The detector remembers the last minute of requests and compares them in pairs. When five or more pairs are very similar, it sounds an alarm. Against the attacks that got through, it sounded the alarm around query 11. The attack only got through around query 56. So the defender got about 47 queries of warning, and it caught all 50 of them first. What if the attacker switches IP address on every request? A detector that watches each address alone catches nothing. But group requests by page and TLS fingerprint, and detection goes back to 100 percent. Even if the attacker slows to one request every 8 to 12 seconds, the warning is still about 45 queries early. On 500 simulated normal sessions, it raised no false alarms. Two caveats. All 50 of those attacks came from one model, logistic regression. And the normal traffic was simulated, not from real users.

**ELI5**

The watcher remembers the last minute of requests and compares them in pairs. Jaccard similarity measures how much two requests overlap, from 0 for nothing in common to 1 for identical. When five or more pairs are at least 85 percent alike, a bell rings. The attacker keeps sending near-copies, so the bell rings around try 11, and the attacker only gets through around try 56.

**Show it this way**

Do Jaccard on the whiteboard with two small word lists. Write union, select, 1, 2, 3 on one side and union, select, 1, 2, 4 on the other. Four words are shared out of six in total, so the score is 0.67. With the detector's own tokenizer on a real query, changing letter case or whitespace scores 1.00 and adding one comment scores 0.75, so near-copies cluster even when the text differs. For rotating IPs, say that the fingerprint is like handwriting: the same tool writes the same way from any address.

**If asked**

The rotating-IP run replays the same queries with a new IP each time, so its numbers match the single-IP run by construction. The informative row is the 0 percent per-IP result.


**Likely questions**

**Q1. Why is the catch rate 100 percent?**

The simulated attacker generates near-copies of one template, so its requests overlap heavily and the detector fires on them. It covers 50 evaders, all logistic regression, and it fails against the adaptive attacker on slide 13.

**Q2. Why does per-IP tracking get 0 percent under rotation?**

Each address sends one request, so no address ever has a pair of similar requests inside its window. Grouping by URI and JA4 pulls the requests back together.

**Q3. Can an attacker spoof or randomize JA4?**

Possibly. Slide 16 lists TLS randomization as a limit and the risk register has JA4 spoofing as R5. I did not test it.

**Q4. How real is the zero false alarms result?**

The benign sessions are simulated from CSIC requests, 10 to 20 requests each with human-like gaps. Zero flags in 7,522 requests bounds the per-request rate near 0.04 percent, but real users could behave differently.

---

## Slide 13: Sensitivity sweep and adaptive limit (1:00)

**Say**

Now let me show you where this breaks. The detector has two dials. One is how long it remembers. The other is how similar two requests must be to count as copies. I tried 35 combinations. My setting, 60 seconds and 85 percent, caught everything with no false alarms. So did many settings around it. If I loosen the similarity dial a lot, normal shoppers start setting off the alarm, up to about a quarter of sessions. If I tighten it too much, I miss attackers. Now the limit. Suppose the attacker knows how my detector works. They add six random junk parameters to every request and wait five seconds or more between tries. The requests no longer look alike, and my detector catches only 26 to 30 percent. One more caveat. I picked these settings using the same normal traffic I report on. So treat the zero false alarms as optimistic.

**ELI5**

There are two dials. One sets how long the watcher remembers, and the other sets how alike two requests must be to count as copies. Too loose and the bell rings for normal shoppers. Too strict and it misses the attacker. A smarter attacker sprinkles random junk on every request so nothing looks alike, and then the watcher mostly misses.

**Show it this way**

Name the two corners "too twitchy" and "too sleepy", and say the chosen setting is in the calm middle. Then tell the room you are showing the failure on purpose, because it is why the next slides add more layers.


**Likely questions**

**Q1. How did you choose 60 seconds and 0.85?**

From the 35-setting sweep, on the same benign data I report on. They sit in a flat zero-false-alarm area, but I did not tune on a separate holdout, so treat the 0.00 percent as optimistic.

**Q2. What if the attacker waits longer than 9 seconds?**

I tested 2.5, 5.0 and 9.0 seconds with 6 nonces, and catch at 5.0 and 9.0 seconds was 30.0 and 26.0 percent. A 60 second window holds fewer requests at slower pacing, so I would expect no improvement, but I did not test it.

**Q3. Is the random nonce attack realistic?**

It assumes the attacker knows the detector's rule, which is the strongest assumption I made. It shows the limit of this one layer. A real attacker may not know the rule.

**Q4. Why is the 2.5 second case still caught?**

At that pacing the 20-request volume cap fires before the bypass, so the detector catches on volume and not on similarity.

---

## Slide 14: Risk map (0:45)

**Say**

Now let's step back and look at the risks. I scored six of them. Each score is likelihood times impact, with each on a scale of 1 to 5. The biggest is the SQL attack getting past the model. It starts at 20, which is critical. With the controls I recommend, it drops to 8, which is medium. Two others start at 12, which is high, and drop to 4, which is low. A warning about these numbers. The scores after controls are my judgment. I didn't measure them. And only one control, the detector, is something I actually tested. The drop from 20 to 8 depends on controls I'm only proposing.

**ELI5**

A risk map is a list of worries. Each worry gets a likelihood number and an impact number, and you multiply them, so 4 times 5 is 20. The after-fix score is what you expect once the fixes are in.

**Show it this way**

Hold up just two numbers for R1, 20 and 8, and say what the arrow between them depends on. Do not read all six rows.


**Likely questions**

**Q1. How did you score likelihood and impact?**

On anchored 1 to 5 scales, by my own judgment. They are not measured.

**Q2. Why does R1 fall from 20 to 8?**

The register assumes OC-1, TC-1 and TC-3 are in place. Those are proposed, so the 8 is a target and not a result.

**Q3. Which score has measured support?**

R2, boundary extraction, because the stateful detector is the control I measured.

---

## Slide 15: Control stack (0:45)

**Say**

So what would I actually recommend? Six controls. Three are technical. TC-2 is the detector I just showed you, and it's the only one I measured. TC-1 cleans up every request the way the database will read it, before scoring. TC-3 sends the uncertain scores to a second check that reads the SQL. Those last two are proposals. Three controls are for people. OC-1 is red-teaming the model automatically before each release. OC-2 is fixing false alarms within four hours. OC-3 is a weekly check that the model hasn't gone stale. The table ties each control to lines in NIST and PCI-DSS, so an auditor can see what covers what.

**ELI5**

Some fixes are machines and some are routines for people. The table matches each fix to the checklist an auditor uses, so nobody has to guess which fix covers which rule.

**Show it this way**

Say the words "built" or "proposed" in front of each control as you name it. Only TC-2 gets "built".


**Likely questions**

**Q1. Which control would you ship first?**

TC-2 is the only one with measurements. My judgment, not a result, is to start there and then measure TC-3's false-positive rate.

**Q2. What is libinjection, and did you test it?**

It is a C library that the slide names as an example of a SQL injection detector for the fallback. I did not integrate or test it. The demo uses the Python `sqlparse` library only to strip comments.

**Q3. How do the controls map to NIST and PCI-DSS?**

Each row names the NIST AI RMF 1.0 functions and PCI-DSS v4.0 requirements it supports, such as PCI-DSS 6.4.1 for web application protection. The mapping is mine, and an auditor may judge the fit differently.

---

## Slide 16: Validity and conclusions (0:50)

**Say**

I want to be upfront about the limits of this work. First, my models are stand-ins that I built. They show how this kind of model behaves. They don't give Cloudflare's real numbers. Second, my dataset is old. It's shop-style web traffic, not modern formats like JSON or GraphQL. Third, I removed about 4,000 confusing rows, so attacks hidden only in headers aren't covered. Fourth, a patient attacker who adds junk and slows down gets past my detector. So the main conclusion is that neither the model score nor the detector is enough alone. The slide says the two proposed controls close the remaining gaps. I'd put it more carefully. They're my proposed answer. I measured the detector, not those two.

**ELI5**

Our guards are stand-ins I built, not the real one, our data is old, we threw some data away, and a clever attacker can adapt. So one layer of defense is not enough, and stacking layers is the safer bet.

**Show it this way**

Count the four limits on your fingers and keep each to one phrase: stand-in models, old data, thrown-away rows, adaptive attacker.


**Likely questions**

**Q1. What would change your conclusion?**

A realistic attacker who defeats the detector without knowing its rule, or a high false-positive rate on real traffic, would weaken the RQ2 result. Testing on live-like traffic is the next step.

**Q2. Does dropping 4,014 rows bias the results?**

It removes four static pages, so attacks that differ only in headers or cookies are not represented. The results apply to query and body attacks only.

**Q3. Does any of this transfer to Cloudflare?**

The behavior of character n-gram models under padding probably transfers in direction, but the rates do not. Measuring Cloudflare would need authorized testing.

**Q4. The slide says TC-1 and TC-3 close adaptive gaps. Did you show that?**

No. I measured the detector and its limit. TC-1 and TC-3 are the proposed answer.

---

## Slide 17: Live demo (2:05)

**Say**

Now let me show you this in action. I'll run two short replays. In the first, one IP address keeps rewriting an attack. Watch two things. The firewall's score, and the detector's status. The score stays low for a long time. Then it climbs. At query 34, it passes 50, and the firewall would let the attack in. But look at the detector. It raised its alarm at query 10, while the score was still way down. That's 24 queries of warning. In the second run, every request comes from a different IP address. The per-address view is blind. But grouping by page and TLS fingerprint still raises the alarm at query 10. This is one example. Across all 50 attacks, the typical warning was 47 queries.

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


**Likely questions**

**Q1. Is the demo live or scripted?**

It replays a real mutation trace from Probe 1 and scores it with the trained models and the real detector code. The pauses between sections are scripted, and the trace is fixed, so it is the same campaign every time.

**Q2. Why this particular campaign?**

It is seed index 1, which the slide's commands pass explicitly (`run_demo.py` itself defaults to 0), an evading logistic regression campaign that reaches allow at query 34. It is faster than the median of 56.5, so it is one example and not a typical case.

**Q3. Why do the rotating-IP numbers match the single-IP run?**

The rotating run replays the same queries with a new IP each time, so the content is identical. The informative part is that the per-IP view goes blind.

---

## Slide 18: Closing (0:30)

**Say**

Let me wrap up. My recommendation is to use three layers together. The model's score. A detector that watches the pattern over the last minute. And a second check that reads the SQL. I measured the first two. The third is a proposal. Everything here is reproducible. It uses a fixed seed of 42, five attack runs, file hashes, and 14 passing tests. Thank you. I'm happy to take questions.

**ELI5**

Use belts and braces. One layer scores each request, one watches for patterns, and one checks the grammar. If a clever attacker slips past one, another can still catch them.

**Show it this way**

Hold up two fingers for the two questions from slide 5 and say the answers: yes they can get in, and yes we can see them coming, until they slow down and add junk.


**Likely questions**

**Q1. What is the contribution?**

A measured offline audit of three model families, a stateful detector evaluated by how many queries of warning it gives, and a control mapping. The detector idea follows the stateful query-probing principle in PRADA, which the report cites. I did not run a broader prior-art search, so I do not claim the idea is new.

**Q2. What would you do next?**

Measure TC-3 with a real rule and a false-positive rate on benign traffic, tune on a separate holdout, and try other attack tools such as SQLMap.

**Q3. Which result are you most sure of?**

The Probe 1 tradeoff between clean accuracy and resistance, since it holds across 750 campaigns. I am least sure of the zero false alarm result, because the benign traffic is simulated.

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
- Check the ATLAS technique IDs on slide 8 against atlas.mitre.org. They match the report, but I could not reach the site to confirm.
- The simulated attacker reads the numeric score, which a real attacker would not see. Say so if asked about the 56.5 queries.
- `presentation_outline.md` still describes the old 14-slide deck, so do not use it for timing.
- Run a timed rehearsal. The budget above is an estimate. Only the demo timings were measured.
