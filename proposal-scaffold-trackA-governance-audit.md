# CMPE 253 Proposal Scaffold — TRACK A: Governance Audit + Threat Mapping

> **This is a scaffold, not a finished proposal.** Every `[FILL]` is your own analysis.
> Track confirmed: **Track A**. Solo project. Follows the Initial-Report checklist from the
> course slides. See [`../../subagents/cmpe253-sec01.agents.md`](../../subagents/cmpe253-sec01.agents.md).
>
> **Selected Topic & Full Design Paper**: See [`cloudflare-waf-governance-audit-design.md`](cloudflare-waf-governance-audit-design.md)
> for the complete Cloudflare ML WAF audit, risk register, and offline probe design.
>
> **Non-negotiables (do not violate):** no live system testing or real user data; offline/
> synthetic/authorized-public evidence only; IEEE citations; separate claims from evidence.

---

## 0. System under audit (choose FIRST)
Pick a *known, deployed* AI system with enough public documentation (system/model card, privacy
notice, papers, incident reports) to audit.
> Candidate: [FILL — e.g., an ML-based network intrusion/firewall anomaly detector, a public
> content-moderation model, a face-recognition API, an LLM assistant]. Your `others/nspm/`
> firewall/anomaly-detection background makes an **ML-based network-security system** a strong,
> well-scoped Track A target.

## 1. Executive summary (~150–250 words)
> [FILL — what system, what you found/plan, top risks and control priorities.]

## 2. System overview & boundary
- What it does, users/stakeholders, deployment setting. [FILL]
- **System boundary:** which components you consider — data sources, model, inference API, UI,
  agents/tools, monitoring. [FILL + one dataflow diagram.]

## 3. Scope, constraints & adversary assumptions
- In/out of scope; adversary assumptions; resource/time constraints. [FILL]
- State clearly **what you will NOT test** (this matters as much as what you do).

## 4. Threat mapping (MITRE ATLAS or equivalent)
Provide **2–3 realistic, end-to-end attack-path narratives** matching the system's interfaces:
| Attack path (narrative) | Assets/goal | ATLAS TTP(s) |
|-------------------------|-------------|--------------|
| [FILL path 1] | | |
| [FILL path 2] | | |
| [FILL path 3] | | |

## 5. Risk register (≥5–8 items — the core artifact)
Define **Likelihood (1–5)** and **Impact (1–5)** scales with **concrete anchors** first, then:
| Risk statement | Asset/goal | L | I | L×I | Key control(s) | Residual risk | Evidence signal |
|----------------|-----------|---|---|-----|----------------|---------------|-----------------|
| [FILL] | | | | | | | |
- Anchors example — L: "commodity capability" (5) … "requires insider access" (1);
  I: "PII exposure / safety harm" (5) … "cosmetic" (1). [FILL your anchors.]
- Show residual risk **after** proposed controls (before/after rating).

## 6. Evidence inventory (separate claims from evidence)
| Source (card/paper/doc) | Claim it supports | Where used |
|-------------------------|-------------------|------------|
| [FILL] | | |
- List **documentation gaps** explicitly (e.g., unclear data retention, no red-teaming) with
  their risk implications. Any control you assert must have a citation or be labeled a proposal.

## 7. Offline probe plan (contained — no live testing)
- Define **1–2 offline/synthetic probes** that support your findings (e.g., input perturbations,
  stress tests on a public/synthetic dataset). [FILL: objective, method, dataset/generator,
  success metric, interpretation limits.]

## 8. Control stack + assurance
For each top risk: (i) technical control(s), (ii) organizational/process control(s), each tied
to an **evidence signal** you would monitor (telemetry, alerts, audit logs). Estimate assurance
qualitatively (coverage, feasibility, efficacy) and note dependencies. [FILL]

## 9. Week 8 → Final Report plan (milestones + owners; solo)
| By | Milestone | Verify |
|----|-----------|--------|
| ~Wk 4 | System selected + boundary + evidence inventory started | ≥5 sources logged |
| ~Wk 6 | Attack paths + ATLAS mapping drafted | 2–3 narratives |
| ~Wk 8 (Initial Report) | Risk register + control stack + probe plan | ≥5–8 risks with L×I |
| Final | Probes run offline + refined controls + residual risk | reproducible artifacts |

## 10. Governance framework mapping (name the specific control)
- Map findings to a **named** framework/control: [FILL — NIST AI RMF (e.g., Measure/Manage
  functions), EU AI Act risk tier, MITRE ATLAS]. No vague "compliance."

## 11. References (IEEE)
- [FILL — verified only; system card, framework docs, incident reports.]

---

### Self-check (from the slide checklist)
- [ ] System is known/deployed with enough public docs to audit.
- [ ] 2–3 attack-path narratives mapped to ATLAS TTPs.
- [ ] Risk register ≥5–8 items with defined L×I anchors + residual risk.
- [ ] Evidence inventory separates claims from evidence; gaps listed.
- [ ] 1–2 offline/synthetic probes — no live testing.
- [ ] Control stack with monitoring signals per top risk.
- [ ] Week 8 → Final milestone plan.
- [ ] IEEE citations; every non-obvious claim cited.
