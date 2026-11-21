# CMPE 253 Track A Presentation Outline (14 Slides: 20 Min Talk + 5 Min Live Demo)

**Title:** Governance Audit and Stateful Telemetry Threat Mapping of Cloudflare Machine Learning Web Application Firewall  
**Presenter:** Pramod Yadav (San Jose State University, CMPE 253 Sec 01)  
**Format:** 20-minute structured presentation + 5-minute live offline terminal demo (`demo/run_demo.py`) = 25 minutes total.

---

## Slide-by-Slide Plan

### Slide 1: Title & Scope Guardrails (1.0 min)
- **Title:** Governance Audit and Stateful Telemetry Threat Mapping of Cloudflare ML WAF
- **Key Talking Points:**
  - Track A (Governance Audit + Threat Mapping) applied to Cloudflare WAF Attack Score (1 to 99).
  - Core thesis: Stateless per-request ML scoring is vulnerable to syntax-preserving SQLi mutations, but black-box mutation requires iterative probing that stateful sequence telemetry catches before evasion.
  - Non-negotiable guardrail: 100% offline evaluation on CSIC 2010 and local surrogates; zero probing of live Cloudflare endpoints.
- **Visual Asset:** Clean title card with Track A badge and offline compliance seal.

### Slide 2: Motivation & Research Questions (1.5 min)
- **Title:** Why Stateless ML WAFs Fail Under Syntax-Preserving Mutation
- **Key Talking Points:**
  - Signature WAFs (OWASP ModSecurity CRS) are brittle; cloud providers added character n-gram ML scoring (Cloudflare Attack Score).
  - Prior work (WAF-A-MoLE 2020, AdvSQLi 2024) shows grammar-preserving mutations evade ML WAFs while preserving SQL execution.
  - Missing defense angle: Black-box fuzzers must issue repeated near-duplicate exploratory queries, leaving a temporal telemetry signature.
  - State **RQ1** (evasion susceptibility on CSIC 2010 surrogates) and **RQ2** (pre-evasion lead-time detection via sliding-window Jaccard + JA4 correlation).
- **Visual Asset:** Side-by-side conceptual contrast (Single-Query Stateless View vs. Multi-Query Stateful Timeline).

### Slide 3: System Architecture & Audit Scope Boundary (1.5 min)
- **Title:** Audited Edge Pipeline and Proposed Stateful Defense Layer
- **Key Talking Points:**
  - Five pipeline stages: Edge Ingestion (JA3/JA4, RFC normalization), Tokenization (char n-grams 2 to 5), ML Attack Score (1 to 99), Decision Gateway (`<20` Block, `20 to 50` Challenge, `>50` Allow), and Proposed Stateful Telemetry + AST Fallback.
  - Stakeholders and protected assets: database integrity, application availability, ML decision integrity, SIEM telemetry fidelity.
  - Explicit in-scope vs. out-of-scope boundaries.
- **Visual Asset:** `figures/fig_architecture.png`

### Slide 4: Evidence Inventory & Public Documentation Gaps (1.5 min)
- **Title:** Evidence-Based Governance Audit (DOC-01 to DOC-11)
- **Key Talking Points:**
  - Separate vendor disclosures (DOC-01, DOC-02) from academic evidence (Valenza 2020, Qu 2024, Floris 2025, Juuti 2019) and standards (NIST AI RMF 1.0, PCI-DSS v4.0).
  - Three documented disclosure gaps:
    1. Proprietary n-gram vocabulary bounds and regularization opacity.
    2. Undisclosed cross-IP correlation for low-and-slow template probing.
    3. Lack of formal edge-to-origin parsing canonicalization guarantees.
- **Visual Asset:** Condensed summary of `report/tables/tab_evidence_inventory.tex` + 3 Gap callout cards.

### Slide 5: MITRE ATLAS Threat Mapping (1.5 min)
- **Title:** Three End-to-End Attack Paths Mapped to MITRE ATLAS
- **Key Talking Points:**
  - **Path 1 (Syntax-Preserving Evasion):** `AML.T0015`, `AML.T0040`, `AML.T0043` -> DB integrity compromise.
  - **Path 2 (Black-Box Boundary Extraction):** `AML.T0024`, `AML.T0042` via rotating residential proxies -> model boundary theft.
  - **Path 3 (Parsing Asymmetry & Complexity DoS):** `AML.T0029`, `AML.T0035` -> edge fail-open bypass.
  - Every attack path links directly to a measurable telemetry signal and primary control.
- **Visual Asset:** `report/tables/tab_atlas_ttp_mapping.tex`

### Slide 6: Risk Register & L x I Risk Heat Map (1.5 min)
- **Title:** Anchored Risk Register (R1 to R6): Initial vs. Residual Risk
- **Key Talking Points:**
  - Anchored 1 to 5 Likelihood and Impact scales with standardized 4-tier thresholds (Low 1 to 5, Medium 6 to 10, High 11 to 15, Critical 16 to 25).
  - Highlight top shifts: `R1` drops Critical (20) -> Medium (8) via adversarial training + AST fallback; `R2` drops High (12) -> Low (4) via stateful Jaccard + JA4 correlation.
  - Every risk links to an observable operational evidence signal.
- **Visual Asset:** `figures/fig_risk_heatmap.png` (side-by-side with compact `report/tables/tab_risk_register.tex` callout).

### Slide 7: Offline Experimental Setup & Clean Baselines (1.5 min)
- **Title:** Deduplicated CSIC 2010 Surrogates and Clean Holdout Performance
- **Key Talking Points:**
  - Strict anti-leakage hygiene: exact deduplication before stratified 70/15/15 split (`DATA_SEED = 42`), TF-IDF char n-grams (2 to 5) fit strictly on train split.
  - Three surrogate architectures: L2 Logistic Regression, Random Forest (200 trees), and GBDT, calibrated to Cloudflare Attack Score (1 to 99).
  - Curated 50 executable SQLi seeds across 5 attack families validated with `sqlparse`.
  - Present verified clean Precision, Recall, F1, AUPRC, and FPR with 95% bootstrap CIs.
- **Visual Asset:** `figures/fig_baseline_roc_pr.png` + `report/tables/tab_baseline_results.tex`

### Slide 8: Probe 1 Setup & Evasion Susceptibility Results (2.0 min)
- **Title:** Probe 1: Syntax-Preserving Mutations Bypass Stateless Surrogates
- **Key Talking Points:**
  - WAF-A-MoLE-inspired grammar operators (inline comments, whitespace substitution, tautology rewrite, case randomization, benign comment padding) over 20 rounds x 5 random seeds.
  - Compare Block-tier bypass (`>= 20`) vs. Allow-tier bypass (`> 50`) across LR, RF, and GBDT.
  - Key finding: Small lexical edits (low normalized Levenshtein distance) disrupt character n-gram distributions without breaking SQL syntax, answering **RQ1**.
- **Visual Asset:** `figures/fig_probe1_evasion_curves.png` + `report/tables/tab_probe1_results.tex`

### Slide 9: Probe 1 Perturbation Cost & Query Footprint (1.5 min)
- **Title:** Small Edit Distance, Large Query Footprint
- **Key Talking Points:**
  - Analyze normalized Levenshtein distance distribution across successful evasions.
  - Crucial operational bridge to Probe 2: Even when final payloads look close to benign traffic, discovering them in a black-box setting consumes multiple sequential exploratory queries.
  - This iterative query sequence is the defender's leverage point.
- **Visual Asset:** `figures/fig_probe1_edit_distance.png`

### Slide 10: Probe 2 Design & Detection Lead-Time Results (2.0 min)
- **Title:** Probe 2 (Research Delta): Stateful Sliding-Window Jaccard + JA4 Telemetry
- **Key Talking Points:**
  - Rolling window (`W = 60s`, `MAX_REQ = 20`) checking pairwise token-set Jaccard similarity (`J >= 0.85`, `>= 5` non-identical pairs) plus cross-IP `URI + JA4` clustering.
  - Compare Alert Query Index vs. Evasion Query Index: positive **Detection Lead Time** gives the WAF gateway margin to throttle or step-up challenge before bypass.
  - Show ablation under rotating proxies: naive per-IP tracking fails while `URI + JA4` restores pre-evasion detection; report benign CSIC 2010 session/request FPR.
- **Visual Asset:** `figures/fig_probe2_lead_time.png` + `report/tables/tab_probe2_results.tex`

### Slide 11: Probe 2 Sensitivity Sweep & Operating Point Selection (1.5 min)
- **Title:** 2D Parameter Sweep (Window W vs. Jaccard Threshold J)
- **Key Talking Points:**
  - Grid sweep across `W in {30, 60, 120, 300}s` and `J in {0.70, 0.75, 0.80, 0.85, 0.90}`, plus tokenizer ablation (`word`, `char3`, `word_and_char3`) and low-and-slow pacing (8 to 12s).
  - Show why `W = 60s, J = 0.85` sits on the favorable detection-vs-FPR knee of the Pareto frontier.
  - Memory feasibility: compact 64-bit token hashes in a bounded per-key deque.
- **Visual Asset:** `figures/fig_probe2_param_sweep.png`

### Slide 12: Layered Control Stack & Governance Mapping (1.5 min)
- **Title:** Operationalizing Results into NIST AI RMF 1.0 & PCI-DSS v4.0
- **Key Talking Points:**
  - Technical controls: `TC-1` RFC normalization, `TC-2` stateful Jaccard + JA4 telemetry, `TC-3` dual-engine SQL AST fallback on tier `[20, 50]`.
  - Organizational controls: `OC-1` CI/CD mutation red-teaming (ModSec-AdvLearn), `OC-2` 4-hour FP triage SLA, `OC-3` weekly drift audits & canary rollouts.
  - Direct compliance traceability to NIST AI RMF 1.0 (`Govern 1.2`, `Map 1.5`, `Measure 2.6/2.7`, `Manage 2.4`) and PCI-DSS v4.0 (`Req 6.4.1`, `Req 10.2`).
- **Visual Asset:** Condensed synthesis of `report/tables/tab_control_stack.tex` and `report/tables/tab_nist_pci_mapping.tex`

### Slide 13: Threats to Validity, Limitations & Conclusion (1.5 min)
- **Title:** Honest Limitations & Key Takeaways
- **Key Talking Points:**
  - Limitations: local TF-IDF surrogates vs. proprietary Cloudflare ensemble; CSIC 2010 legacy HTTP schema vs. JSON/GraphQL; `sqlparse` syntax checks vs. live RDBMS execution; adaptive attacker countermeasures (ultra-slow pacing, random benign padding, TLS randomization).
  - Conclusion: Combining stateless ML scoring with stateful sequence telemetry and AST fallback converts silent single-query bypasses into early-warning multi-query alarms.
- **Visual Asset:** Summary takeaway scorecard (RQ1, RQ2, Governance Impact).

### Slide 14: Live Offline Demo Script (5.0 min)
- **Title:** Live Demo: Stateless Bypass vs. Stateful Pre-Evasion Catch
- **Live Terminal Sequence (Strictly Offline):**
  1. **Scenario 1 (Single-IP Mutation Loop, ~2.0 min):**
     ```bash
     /Users/sp1ffygeek/venvs/nanolm/bin/python demo/run_demo.py --model logistic_regression --seed-idx 0 --delay 0.45
     ```
     *Narrate:* Watch Attack Score climb from `< 20` (BLOCK) through `20 to 50` (CHALLENGE) to `> 50` (ALLOW) while the Stateful Jaccard Detector raises an early IOC alert multiple queries BEFORE bypass.
  2. **Scenario 2 (Rotating Proxy Evasion + URI/JA4 Recovery, ~2.0 min):**
     ```bash
     /Users/sp1ffygeek/venvs/nanolm/bin/python demo/run_demo.py --model random_forest --seed-idx 2 --proxy-rotation --delay 0.35
     ```
     *Narrate:* Per-IP tracking misses the rotating proxy attacker, whereas Multi-Signal `(Endpoint, JA4)` correlation flags the campaign well ahead of stateless bypass.
  3. **Backup Dry-Run Command (if time-constrained or offline fallback needed, ~1.0 min):**
     ```bash
     /Users/sp1ffygeek/venvs/nanolm/bin/python demo/run_demo.py --fast --proxy-rotation
     ```
  4. **Q&A Buffer:** Highlight deterministic reproducibility (`DATA_SEED=42`, `MUTATION_SEEDS=0..4`, `TRAFFIC_SEEDS=0..4`) and open audit artifacts in `results/`.
