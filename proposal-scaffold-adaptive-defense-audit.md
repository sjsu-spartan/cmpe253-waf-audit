# CMPE 253 Proposal Scaffold — Adaptive vs. Non-Adaptive Robustness Audit

> **This is a scaffold, not a finished proposal.** Every `[FILL]` is your own analysis/decision.
> Per [`../../agents.md`](../../agents.md) and this course's **strict GenAI policy**
> ([`../../subagents/cmpe253-sec01.agents.md`](../../subagents/cmpe253-sec01.agents.md)),
> ChatGPT/Gemini/Copilot may **not** write your prose or solve the problem — the threat model,
> analysis, and text must be yours. This file only gives you structure. Solo project (confirmed).
>
> Working title idea: **"Does It Actually Defend? An Adaptive-Attack Audit of a Published
> Adversarial Defense."** ← rename to your own.

---

## 0. One-sentence contribution (write this FIRST)
> We audit [FILL: the specific published defense] on [FILL: CIFAR-10 + model] and show its
> reported robustness [FILL: drops by X% / holds] under an **adaptive** attack, mapping the
> finding to [FILL: NIST AI RMF Measure / MITRE ATLAS].

## 1. Problem statement & motivation
- Many published defenses report robustness against a **fixed** attack, then fail against an
  attacker who adapts — a documented, systemic problem (Athalye et al. 2018, "Obfuscated
  Gradients"; Tramèr et al. 2020, "Adaptive Attacks"). [FILL: argue why this matters for
  deployed AI security, with citations.]

## 2. Threat model (REQUIRED — this is the security equivalent of an RQ)
Specify precisely — a vague threat model is the top must-fix here:

| Dimension | Your choice |
|-----------|-------------|
| Attacker **goal** | [FILL: untargeted misclassification / targeted] |
| Attacker **knowledge** | [FILL: white-box (full gradients) vs. black-box (query-only)] |
| Attacker **capability/budget** | [FILL: L∞ perturbation ε = ___, query limit = ___] |
| Defender assumptions | [FILL: what the defense assumes about the attacker] |

## 3. Research questions → metric → baseline (REQUIRED table)

| RQ | Metric | Baseline | Success threshold |
|----|--------|----------|-------------------|
| RQ1: Does the defense hold under the **same (non-adaptive)** attack it was evaluated on? | **Robust accuracy** @ ε | Undefended model + paper's reported number | [FILL: reproduce within ±X%] |
| RQ2: Does it hold under an **adaptive** attack targeting its mechanism? | **Robust accuracy / attack success rate** | RQ1 non-adaptive result | [FILL: quantify the drop] |
| RQ3: Is the apparent robustness **gradient masking**? | Black-box transfer ASR vs. white-box | Expectation: if masking, black-box > white-box | [FILL] |

- **Metric note:** report **robust accuracy** and **attack success rate**, not clean accuracy.
- **Special check (this course's core lesson):** RQ3 is the gradient-masking test — including it
  is what separates a rigorous audit from a naive one.

## 4. Related work & positioning
- [FILL: cite the defense you're auditing; Athalye 2018; Tramèr 2020; Carlini & Wagner 2017 (C&W attack); the attack library you use (e.g., AutoAttack, Croce & Hein 2020).]
- Delta: [FILL — "we provide a reproducible adaptive-attack audit of defense X with a
  gradient-masking diagnostic."]
- ⚠️ Integrity: verify every citation is real (a fabricated-citation risk was flagged elsewhere).

## 5. Data & models
| Field | Value |
|-------|-------|
| Dataset | CIFAR-10 (public, standard) |
| Model | [FILL: e.g., ResNet-18 / WideResNet-28-10] |
| Defense under audit | [FILL: adversarial training / input purification / detection] |
| Attack library | [FILL: AutoAttack / Foolbox / torchattacks — cite] |

## 6. Methodology
1. Reproduce the defense + its reported non-adaptive robustness (RQ1).
2. Design an **adaptive** attack against its specific mechanism (RQ2). [FILL: how you adapt —
   e.g., BPDA for non-differentiable preprocessing, EOT for randomized defenses.]
3. Run black-box transfer to diagnose gradient masking (RQ3).

## 7. Experimental design
- Sweep ε ∈ [FILL]; report robust accuracy vs. ε curves.
- Compare: undefended | defended (non-adaptive) | defended (adaptive) | defended (black-box).
- **Statistical rigor:** multiple seeds; report variance. Attacks are deterministic per seed but
  report across model seeds.

## 8. Reproducibility
- Public repo, pinned environment, fixed seeds, documented attack hyperparameters.
- Hardware disclosure: [FILL — CIFAR-10 scale runs on a single GPU / Colab].

## 9. Feasibility & timeline (solo, ~16 weeks)

| By | Milestone | Verify |
|----|-----------|--------|
| ~Wk 3–4 | CIFAR-10 model + defense reproduced | reproduce paper's clean + robust acc ±ε |
| ~Wk 7–8 | Non-adaptive robustness confirmed (RQ1) | robust-acc curve |
| ~Wk 10–11 | Adaptive attack implemented (RQ2) | measured drop |
| ~Wk 13 | Gradient-masking diagnostic (RQ3) + governance mapping | black-box vs white-box comparison |
| End of term | Report + presentation | reproducible repo |

- **Contingency:** if the chosen defense is too complex to adapt, fall back to a simpler,
  well-documented defense (e.g., basic input transformation) — same audit structure applies.

## 10. Ethics, limitations & dual-use
- Auditing defenses is **defensive** research; attacks are on your own models only. [FILL]
- Responsible disclosure: [FILL — if you find a flaw in a published defense, how you'd report it].
- Limitation: findings are specific to CIFAR-10 scale; note generalization caveats. [FILL]

## 11. Governance mapping (course-specific — required)
- Map your audit to a **named** framework, not a vague "compliance" claim:
  [FILL: NIST AI RMF "Measure 2.7" (robustness) / MITRE ATLAS evasion tactics / EU AI Act
  robustness requirements — pick and cite the specific control.]

## 12. References
- [FILL — verified only.]

---

### Self-check before submitting (from the rubric)
- [ ] Explicit threat model (goal / knowledge / budget).
- [ ] RQ2 tests an **adaptive** attack, not just the paper's attack.
- [ ] RQ3 includes a **gradient-masking** diagnostic.
- [ ] Metrics are robust accuracy / ASR, not clean accuracy.
- [ ] Governance mapping cites a **specific** control.
- [ ] Dual-use / responsible-disclosure paragraph present.
- [ ] All work is your own (no GenAI for core content, per syllabus).
- [ ] No fabricated citations.
