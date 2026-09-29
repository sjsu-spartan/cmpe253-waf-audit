# Governance Audit and Stateful Telemetry Threat Mapping of Cloudflare ML Web Application Firewall

**Course**: CMPE 253 Sec 01: AI Threat Intelligence (Fall 2026)  
**Deliverable**: Track A Project Design and Approach Paper (Initial Report & Publication Blueprint)  
**Author**: Pramod Yadav (Solo)  
**Track**: Track A (Governance Audit + Threat Mapping)  
**Target System**: Cloudflare ML Web Application Firewall (WAF Attack Score & Bot Management)

---

## 1. Executive Summary

This paper presents an evidence-based governance audit and threat mapping of Cloudflare's machine learning Web Application Firewall (WAF Attack Score engine). While commercial cloud WAFs increasingly claim robust machine learning defense against zero-day web injection attacks, academic prior art demonstrates that character n-gram and tokenization-based classifiers remain vulnerable to syntax-preserving adversarial mutations (e.g., via tools like WAF-A-MoLE). 

This project executes the complete CMPE 253 Track A rubric:
1. Auditing Cloudflare's publicly documented architecture, feature pipelines, and compliance claims under PCI-DSS v4.0 and NIST AI RMF 1.0.
2. Formulating three end-to-end attack paths mapped to MITRE ATLAS techniques, supported by an anchored $L \times I$ risk register.
3. Conducting two contained, offline empirical probes without interacting with live Cloudflare infrastructure:
   - **Probe 1 (Adversarial Evasion)**: Benchmarking the bypass rate of syntax-preserving SQL injection mutations against a surrogate ML WAF trained on the public CSIC 2010 HTTP dataset.
   - **Probe 2 (Stateful Telemetry Detection - Research Delta)**: Implementing and evaluating a sliding-window Jaccard similarity telemetry detector (from Lecture 2) to demonstrate how defenders can catch iterative boundary fuzzing before the adversary discovers an evasive payload.
4. Structuring a layered technical and organizational control stack with concrete telemetry monitoring signals.

---

## 2. System Under Audit & Architectural Boundaries

### 2.1 System Overview
Cloudflare WAF is an edge-deployed security solution that inspects HTTP/HTTPS traffic to prevent application-layer attacks (SQL injection, cross-site scripting, remote code execution) and automated bot abuse. The core machine learning component is the **WAF Attack Score** model, which evaluates incoming HTTP request fields and assigns a malicious probability score from 1 (almost certainly malicious) to 99 (almost certainly clean).

```
                      INCOMING HTTP REQUEST
                               │
                               ▼
        ┌──────────────────────────────────────────────┐
        │ Cloudflare Edge Ingestion Layer (Anycast)    │
        │ - URI, Headers, Query Params, POST Body      │
        │ - TLS Fingerprint (JA3/JA4), IP Reputation   │
        └──────────────────────┬───────────────────────┘
                               │
                               ▼
        ┌──────────────────────────────────────────────┐
        │ Feature Extraction & Tokenization Engine     │
        │ - Character n-grams, word tokens             │
        │ - Payload entropy, character distributions   │
        └──────────────────────┬───────────────────────┘
                               │
                               ▼
        ┌──────────────────────────────────────────────┐
        │ ML Inference Pipeline                        │
        │ - WAF Attack Score Model (Score: 1 to 99)    │
        │ - Bot Management Classifier (Score: 1 to 99) │
        └──────────────────────┬───────────────────────┘
                               │
                               ▼
        ┌──────────────────────────────────────────────┐
        │ Threshold & Rules Gateway                    │
        │ - Score < 20: Auto-Block (HTTP 403)          │
        │ - Score 20-50: Managed Challenge (CAPTCHA)   │
        │ - Score > 50: Pass to Origin Server          │
        └──────────────────────┬───────────────────────┘
                               │
                               ▼
        ┌──────────────────────────────────────────────┐
        │ Telemetry & Logging Feedback Loop            │
        │ - Security Analytics GraphQL API / SIEM logs │
        │ - Customer false positive rule overrides     │
        └──────────────────────────────────────────────┘
```

### 2.2 System Boundaries & Non-Negotiable Scoping
* **Components Considered (In Scope)**:
  * HTTP request inspection interface (URI, query parameters, body payloads).
  * Feature tokenization and surrogate ML scoring logic.
  * Threshold gating mechanisms (Block, Challenge, Allow).
  * Log telemetry and sliding-window query detection.
  * Public documentation, architecture blog posts, and compliance disclosures.
* **Explicit Exclusions (Out of Scope / Non-Negotiables)**:
  * **No live system testing or active probing of Cloudflare production servers.** All empirical evaluations are conducted strictly offline on local compute using public datasets and surrogate models.
  * No access to Cloudflare proprietary model weights, internal training corpora, or private client configurations.

---

## 3. Stakeholders, Assets & Harm Surface

### 3.1 Protected Assets
1. **Backend Database Integrity & Confidentiality**: Protection against unauthorized exfiltration via SQL injection.
2. **Web Application Availability**: Prevention of resource exhaustion from algorithmic denial of service.
3. **ML Decision Integrity**: Accuracy of threat classification scores against adversarial distortion.
4. **Security Telemetry Fidelity**: Reliability of firewall logs against stealthy evasion.

### 3.2 Stakeholders & Harm Surface
* **Enterprise Web Operators**: Face severe financial, regulatory (GDPR, PCI-DSS), and reputational harm if malicious payloads evade WAF inspection and breach customer records.
* **End Users**: Suffer denial of service if false positive blocks trigger incorrectly on legitimate traffic.
* **Security Operations Center (SOC) Analysts**: Suffer alert fatigue if detection thresholds are poorly calibrated, or visibility blindness if iterative attack probing goes unmonitored.

---

## 4. Threat Mapping & Risk Model (MITRE ATLAS)

We map three realistic attack narratives to the MITRE ATLAS framework:

### Attack Path 1: Adversarial Evasion via Syntax-Preserving Payload Mutation (AML.T0015)
* **Goal**: Execute arbitrary SQL injection on the backend database without triggering WAF blocking.
* **Narrative**: An attacker takes a known SQL injection string and applies grammar-preserving mutations (inline SQL comments `/*!50000SELECT*/`, whitespace substitution, and hex encoding). These mutations alter character n-gram frequencies, causing the ML Attack Score to rise above the block threshold (score > 50) while remaining fully executable on the target MySQL/PostgreSQL backend.
* **ATLAS TTPs**:
  * AML.T0015: Evade ML Model
  * AML.T0040: ML-Enabled Evasion
  * AML.T0043: Craft Adversarial Data

### Attack Path 2: Black-Box Decision Boundary & Threshold Extraction (AML.T0024)
* **Goal**: Infer the exact numerical scoring thresholds and token sensitivities of the WAF.
* **Narrative**: An attacker issues low-volume, automated HTTP requests across distributed residential IP proxies (to avoid volumetric rate limiting). By systematic parameter sweeping (varying single tokens and observing HTTP 403 versus 200 responses), the attacker maps out the decision boundary to identify blind spots for zero-day exploitation.
* **ATLAS TTPs**:
  * AML.T0024: Model Inversion / Extraction
  * AML.T0042: Verify Attack

### Attack Path 3: Algorithmic Complexity & Parsing Asymmetry Denial of Service (AML.T0029)
* **Goal**: Force WAF inspection bypass or edge latency spikes.
* **Narrative**: An attacker constructs nested multipart/form-data payloads with deliberate parsing ambiguities. The edge ML tokenizer spends excessive CPU time parsing the payload or aborts inspection and fails open, allowing malicious payloads to reach the origin server.
* **ATLAS TTPs**:
  * AML.T0029: Denial of ML Service
  * AML.T0035: ML Artifact Manipulation

---

## 5. Risk Register Table

### 5.1 Anchored Rating Scales
* **Likelihood Scale (1 to 5)**:
  * **1 (Rare)**: Requires zero-day parser vulnerability or insider access to edge worker source code.
  * **2 (Unlikely)**: Requires custom reinforcement learning attack pipelines and distributed proxy budgets.
  * **3 (Possible)**: Uses automated black-box mutation toolkits (e.g., WAF-A-MoLE) with proxy rotation.
  * **4 (Likely)**: Uses public SQLMap tamper scripts and standard evasion techniques.
  * **5 (Almost Certain)**: Commodity web vulnerability scanners or manual parameter encoding.
* **Impact Scale (1 to 5)**:
  * **1 (Negligible)**: Isolated log noise; no backend impact.
  * **2 (Minor)**: Occasional false positive challenge pages shown to legitimate users.
  * **3 (Moderate)**: Unauthorized read access to non-sensitive application metadata.
  * **4 (Major)**: Critical database exfiltration, credential dumping, or persistent defacement.
  * **5 (Catastrophic)**: Complete database compromise, ransomware deployment, or major regulatory fine (GDPR / PCI-DSS revocation).

### 5.2 Risk Register Matrix

| ID | Risk Statement | Asset Impacted | Init L | Init I | Init L*I | Proposed Controls | Res L | Res I | Res L*I | Evidence Signal |
|:---|:---|:---|:---:|:---:|:---:|:---|:---:|:---:|:---:|:---|
| **R1** | Syntax-preserving SQLi mutation evades ML Attack Score threshold | Database Integrity & Confidentiality | 4 | 5 | **20 (High)** | Domain-constrained adversarial training; dual-engine validation with strict AST parser | 2 | 4 | **8 (Med)** | Anomaly spikes in AST parser discrepancy logs |
| **R2** | Distributed low-and-slow probing extracts ML decision boundaries | ML Model Confidentiality | 4 | 3 | **12 (Med)** | Stateful sliding-window query similarity detection; adaptive threshold jittering | 2 | 2 | **4 (Low)** | Near-duplicate query alert rate in sliding 60s windows |
| **R3** | Parsing asymmetry between edge tokenizer and backend database | WAF Defense Integrity | 3 | 4 | **12 (Med)** | RFC-strict HTTP normalization before tokenization; fail-closed parsing policies | 1 | 4 | **4 (Low)** | Edge inspection timeout counters and parsing error metrics |
| **R4** | High false positive challenge rate on benign customer traffic | Business Availability & User Trust | 3 | 3 | **9 (Med)** | Managed Challenge intermediate gating; automated false positive feedback retraining queue | 2 | 2 | **4 (Low)** | Drop-off rate on Managed Challenge CAPTCHAs |
| **R5** | Bot Management JA4 fingerprint spoofing via headless browsers | Client Authentication & Bot Filtering | 4 | 3 | **12 (Med)** | Multi-signal behavioral biometrics; step-up device attestation | 2 | 3 | **6 (Low)** | Browser API canvas/audio entropy inconsistency alerts |
| **R6** | Concept drift in web application traffic degrades ML detection recall | Model Accuracy Over Time | 3 | 4 | **12 (Med)** | Weekly clean-holdout drift evaluation; automated canary shadow model deployments | 1 | 3 | **3 (Low)** | Divergence score between shadow model and production model |

---

## 6. Evidence Inventory & Public Documentation Audit

### 6.1 Evidence Inventory

| Source Identifier | Document Title & Type | Key Public Claim Supported | Section Used in Audit |
|:---|:---|:---|:---|
| **DOC-01** | Cloudflare Engineering (2021): *Inside WAF Attack Score* | Describes character n-gram tokenization and ensemble ML scoring (1 to 99). | § 2.1 Architecture Overview |
| **DOC-02** | Cloudflare Learning Center: *Bot Management Architecture* | Explains behavioral analysis, machine learning heuristics, and JA3/JA4 fingerprinting. | § 2.1 Edge Ingestion |
| **DOC-03** | PCI Security Standards Council (2022): *PCI-DSS v4.0 Standard* | Requirement 6.4 mandates automated technical solutions to detect/prevent web attacks. | § 9 Governance Mapping |
| **DOC-04** | Valenza et al. (SoftwareX 2020): *WAF-A-MoLE* | Validates that semantics-preserving mutations bypass character-based ML WAFs. | § 7.1 Empirical Probe 1 |
| **DOC-05** | Qu et al. (IEEE TIFS 2024): *AdvSQLi* | Demonstrates that commercial cloud WAF services exhibit structural evasion blind spots. | § 4 Threat Mapping |
| **DOC-06** | Floris et al. (IEEE TIFS 2025): *ModSec-AdvLearn* | Demonstrates robust adversarial training defenses for web injection detection. | § 8 Control Stack |

### 6.2 Documentation Gaps
1. **Proprietary Feature Weighting**: Cloudflare does not disclose the exact token vocabulary, n-gram bounds, or loss function weights used in its Attack Score engine.
2. **Boundary-Probing Protections**: Public documentation does not state whether Cloudflare correlates low-and-slow boundary-probing queries across unrelated IP addresses that submit identical mutated templates.
3. **Parsing Normalization Guarantees**: Public whitepapers lack formal guarantees on how edge tokenizers handle exotic Unicode encodings and multipart boundary collisions relative to origin web servers.

---

## 7. Empirical Offline Probe Plan (No Live Testing)

### 7.1 Probe 1: Adversarial Payload Mutation Stress Test
* **Objective**: Measure the extent to which syntax-preserving mutations degrade the detection recall of a surrogate ML WAF classifier.
* **Surrogate Setup**: Train a surrogate ML WAF classifier (character TF-IDF with Logistic Regression and Random Forest, matching the baseline in Valenza et al.) on the public CSIC 2010 HTTP Dataset.
* **Mutation Engine**: Use the open-source `WAF-A-MoLE` engine to apply 20 rounds of semantics-preserving mutations to standard SQL injection payloads (comment insertion, whitespace swapping, tautology changes).
* **Evaluation Metrics**:
  * Clean Detection Accuracy vs. Adversarial Evasion Rate.
  * Average Number of Mutation Rounds to achieve evasion.
  * Token distance (Levenshtein distance) between original and evasive payloads.

### 7.2 Probe 2 (The Research Delta): Stateful Telemetry Detection of Mutation Fuzzing
* **Objective**: Evaluate whether a sliding-window similarity detector can identify an adversary *during the search phase* before they discover an evasive payload.
* **Methodology**:
  1. Generate synthetic access logs simulating two traffic streams:
     * Stream A: Normal benign user browsing behavior (varied endpoints, low query similarity).
     * Stream B: An adversary executing WAF-A-MoLE mutation loops (repeated requests with minor character variations).
  2. Implement the sliding-window detector from Lecture 2:
     * Window Size: $W = 60\text{ seconds}$.
     * Volume Cap: $\text{MAX\_REQ} = 20\text{ requests}$.
     * Similarity Threshold: Jaccard Similarity $J(p_1, p_2) \ge 0.85$ over word/token sets.
  3. **Research Metric**: Calculate the **Detection Lead Time** (number of queries before the detector raises an alert) versus the **Evasion Step** (number of queries required for WAF-A-MoLE to find a bypass).

---

## 8. Layered Control Stack & Assurance Plan

### 8.1 Technical Controls
1. **Strict Input Normalization**: Enforce RFC-compliant decoding (URL decoding, Unicode normalization, stripping comment null-bytes) before passing payloads to the ML tokenizer.
2. **Stateful Sequence Telemetry**: Deploy sliding-window Jaccard similarity monitoring at the edge to catch and throttle accounts/sessions exhibiting automated mutation patterns.
3. **Dual-Engine Consensus Verification**: Route any request with an ambiguous ML Attack Score (scores between 20 and 50) through a deterministic Abstract Syntax Tree (AST) SQL parser.

### 8.2 Organizational and Process Controls
1. **Automated Mutation Red-Teaming**: Integrate WAF-A-MoLE into continuous integration pipelines to benchmark model retraining checkpoints against adversarial mutations before edge deployment.
2. **False Positive Triage Playbooks**: Standardized operational playbooks to review customer-reported false positive blocks within 4 hours.

### 8.3 Assurance Estimation
* **Coverage**: High for SQL injection and XSS variants; moderate for novel zero-day protocol exploits.
* **Feasibility**: High. The sliding-window detector requires minimal memory (storing token hashes in a rolling deque).
* **Expected Efficacy**: Significantly raises attacker cost by converting single-request stateless evasion into detectable multi-request stateful alarms.

---

## 9. Governance Framework Alignment

### 9.1 NIST AI Risk Management Framework (NIST AI RMF 1.0)
* **Govern 1.2**: Establishes transparent risk appetite thresholds between false positive customer blocks and malicious exploit pass rates.
* **Map 1.5**: Formalizes system boundaries, input interfaces, and adversary assumptions.
* **Measure 2.6 & 2.7**: Mandates empirical adversarial robustness benchmarking and continuous telemetry tracking.
* **Manage 2.4**: Connects automated alert signals to incident response and rollback mechanisms.

### 9.2 Payment Card Industry Data Security Standard (PCI-DSS v4.0)
* **Requirement 6.4.1**: Mandates that public-facing web applications are protected by an automated technical solution that detects and prevents web-based attacks.
* **Requirement 10.2**: Mandates automated audit trails and anomaly logging for all administrative and edge security events.

---

## 10. Project Execution Roadmap & Milestones

| Timeline | Phase | Key Milestone & Deliverable | Verification Artifact |
|:---|:---|:---|:---|
| **Weeks 4 to 5** | Scoping & System Setup | Freeze Cloudflare architecture profile; set up CSIC 2010 dataset and train baseline surrogate ML model. | Clean classification report (Precision, Recall, F1). |
| **Weeks 6 to 7** | Threat Modeling & ATLAS | Draft 3 attack narratives; compute initial $L \times I$ risk register; integrate WAF-A-MoLE mutation script. | Executable mutation test script. |
| **Week 8** | **Initial Report Submission** | Complete Track A Initial Report with public evidence inventory, threat mapping, risk register, and probe specifications. | **CMPE 253 Initial Report Deliverable**. |
| **Weeks 9 to 11** | Empirical Probing | Run Probe 1 (evasion benchmark) and Probe 2 (stateful sliding-window telemetry detector); perform parameter sweeps on window size and Jaccard threshold. | Empirical result plots (Detection Lead Time vs. Evasion Rate). |
| **Weeks 12 to 14** | Control Stack & Synthesis | Formalize NIST AI RMF governance mapping; validate residual risk calculations; document assurance recommendations. | Complete control stack documentation. |
| **Week 15 to 16** | Final Report & Demo | Deliver final written report and presentation slides. | **CMPE 253 Final Project Report**. |
| **Post-Term** | Academic Conversion | Format empirical findings into IEEE two-column conference template (6 to 8 pages) targeting ACM AISec or SafeAI @ AAAI. | Ready-to-submit workshop manuscript. |

---

## 11. Verified IEEE References

1. [1] A. Valenza, L. Demetrio, G. Costa, and L. Verderame, "WAF-A-MoLE: An adversarial tool for assessing ML-based WAFs," *SoftwareX*, vol. 11, p. 100481, 2020. [DOI: 10.1016/j.softx.2020.100481](https://doi.org/10.1016/j.softx.2020.100481).
2. [2] Z. Qu, X. G. Ling, T. Wang, et al., "AdvSQLi: Generating Adversarial SQL Injections Against Real-World WAF-as-a-Service," *IEEE Transactions on Information Forensics and Security*, vol. 19, pp. 2450-2465, 2024. [DOI: 10.1109/TIFS.2024.3358057](https://openalex.org/W4390659426).
3. [3] G. Floris, C. Scano, B. Montaruli, B. Biggio, L. Demetrio, and G. Giacinto, "ModSec-AdvLearn: Countering Adversarial SQL Injections With Robust Machine Learning," *IEEE Transactions on Information Forensics and Security*, vol. 20, 2025. [DOI: 10.1109/TIFS.2025.3583234](https://doi.org/10.1109/tifs.2025.3583234).
4. [4] M. Amouei, M. Rezvani, and M. Fateh, "RAT: Reinforcement-Learning-Driven and Adaptive Testing for Vulnerability Discovery in Web Application Firewalls," *IEEE Transactions on Dependable and Secure Computing*, vol. 19, no. 5, pp. 3121-3135, 2022. [DOI: 10.1109/TDSC.2021.3095349](https://openalex.org/W3180874179).
5. [5] A. McCarthy, E. Ghadafi, P. Andriotis, et al., "Functionality-Preserving Adversarial Machine Learning for Robust Classification in Cybersecurity and Intrusion Detection Domains: A Survey," *Journal of Cybersecurity and Privacy*, vol. 2, no. 1, pp. 154-184, 2022. [DOI: 10.3390/jcp2010010](https://openalex.org/W4221064655).
6. [6] National Institute of Standards and Technology, *Artificial Intelligence Risk Management Framework (AI RMF 1.0)*, NIST Trustworthy and Responsible AI, NIST AI 100-1, Jan. 2023. [DOI: 10.6028/NIST.AI.100-1](https://doi.org/10.6028/NIST.AI.100-1).
7. [7] A. Vassilev et al., *Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations*, NIST Special Publication (SP) 800-225 / AI 100-2e2023, 2024. [DOI: 10.6028/NIST.AI.100-2e2023](https://openalex.org/W4408670415).
8. [8] PCI Security Standards Council, *Payment Card Industry Data Security Standard: Requirements and Testing Procedures, Version 4.0*, Mar. 2022.
9. [9] MITRE Corporation, *Adversarial Threat Landscape for Artificial-Intelligence Systems (ATLAS)*, 2024. [Online]. Available: https://atlas.mitre.org.
10. [10] C. Torrano-Gimenez, A. Perez-Villegas, and G. Alvarez, "A dataset for web application security," in *International Conference on Information Security and Assurance*, Berlin, Heidelberg: Springer, 2010, pp. 30-41. (CSIC 2010 HTTP Dataset).
