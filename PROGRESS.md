# CMPE 253 Track A Project Progress Tracker (Linear F26-1 to F26-56)

Maps all 56 Linear issues in team `F26` (project `P-F26-3`) to exact project file paths and verified execution status as of **2026-11-21** so Linear can be bulk-updated in one pass.

**Status Key:**
- `Done`: Code executed, unit tests passed, empirical JSON/CSV/PNG/LaTeX outputs verified on disk.
- `Author Action Pending`: Engineering artifacts, verified tables, figures, and scaffolds are done; author prose/slides/live demo capture remains (per course Turnitin integrity policy).
- `In Review`: Submitted Initial Report deliverable ready to mark Done on Linear.
- `Todo`: Post-term workshop manuscript conversion (defer until after finals).

---

## Parent Tasks Overview (F26-1 to F26-10)

| Issue | Linear Title | Owner / Phase | Primary Project Artifact(s) | Status |
| :--- | :--- | :--- | :--- | :--- |
| **F26-1** | Task 1: Scoping & System Boundary Definition (Cloudflare ML WAF) | Agent 4 | `src/generate_governance_figs.py` -> `figures/fig_architecture.png`, `report/final_report_scaffold.tex` | Done |
| **F26-2** | Task 2: Dataset Preparation & Baseline Surrogate Model Training | Agent 1 | `data/csic_*.csv`, `data/sqli_seeds_50.json`, `models/*.joblib`, `results/baseline_metrics.json`, `figures/fig_baseline_roc_pr.png` | Done |
| **F26-3** | Task 3: MITRE ATLAS Threat Mapping (3 End-to-End Narratives) | Agent 4 | `report/tables/tab_atlas_ttp_mapping.tex`, `report/final_report_scaffold.tex` | Done |
| **F26-4** | Task 4: Risk Register Table with Anchored L x I Scales | Agent 4 | `report/tables/tab_risk_register.tex`, `figures/fig_risk_heatmap.png` | Done |
| **F26-5** | Deliverable: Initial Report (2-Page Abstract & Proposal) | Author | `initial_report_ieee_single_column.tex` | In Review |
| **F26-6** | Task 6: Probe 1: Adversarial Payload Mutation Stress Test (WAF-A-MoLE) | Agent 2 | `src/mutator.py`, `src/probe1_evasion.py`, `results/probe1_*.json`, `figures/fig_probe1_*.png` | Done |
| **F26-7** | Task 7: Probe 2: Stateful Sliding-Window Telemetry Detector (Research Delta) | Agent 3 | `src/stateful_detector.py`, `src/probe2_telemetry.py`, `results/probe2_metrics.json`, `results/probe2_sweep.csv`, `figures/fig_probe2_*.png` | Done |
| **F26-8** | Task 8: Layered Control Stack & NIST AI RMF Governance Mapping | Agent 4 | `report/tables/tab_control_stack.tex`, `report/tables/tab_nist_pci_mapping.tex` | Done |
| **F26-9** | Task 9: Deliverable: CMPE 253 Final Report & Presentation (Weeks 15-16) | Author + Agents | `report/final_report_scaffold.tex` (compiles cleanly with 0 warnings), `slides/presentation_outline.md`, `demo/run_demo.py`, `README.md`, `requirements.txt` | Author Action Pending |
| **F26-10** | Task 10: Academic Workshop Manuscript Preparation (Post-Term Publication) | Author | Post-term IEEE/ACM 2-column conversion | Todo |

---

## Complete Subtask Checklist (F26-11 to F26-56)

| Issue | Parent | Linear Title | Exact Artifact Path(s) | Status |
| :--- | :--- | :--- | :--- | :--- |
| **F26-11** | F26-1 | Subtask 1.1: Document Cloudflare Edge Feature Ingestion | `report/final_report_scaffold.tex`, `initial_report_ieee_single_column.tex` | Done |
| **F26-12** | F26-1 | Subtask 1.2: Document WAF Attack Score Ranges and Action Thresholds | `report/final_report_scaffold.tex`, `src/waf_interface.py` | Done |
| **F26-13** | F26-1 | Subtask 1.3: Document Formal Scope Boundary & Non-Negotiables | `report/final_report_scaffold.tex`, `CONTRACT.md`, `README.md` | Done |
| **F26-14** | F26-1 | Subtask 1.4: Render Architecture & Dataflow Diagram | `figures/fig_architecture.png` (visually verified) | Done |
| **F26-15** | F26-2 | Subtask 2.1: Preprocess CSIC 2010 HTTP Dataset | `data/csic_train.csv`, `data/csic_val.csv`, `data/csic_test.csv`, `data/csic_benign_test.csv` (97,065 raw -> 34,585 unique) | Done |
| **F26-16** | F26-2 | Subtask 2.2: Implement Tokenization & TF-IDF Extraction Pipeline | `models/vectorizer.joblib`, `src/waf_interface.py` (char 2-5 n-grams, 20k features) | Done |
| **F26-17** | F26-2 | Subtask 2.3: Train Baseline Surrogate ML WAF Classifiers | `models/{logistic_regression,random_forest,gbdt}.joblib` | Done |
| **F26-18** | F26-2 | Subtask 2.4: Generate Clean Baseline Evaluation Metrics | `results/baseline_metrics.json`, `figures/fig_baseline_roc_pr.png`, `report/tables/tab_baseline_results.tex` | Done |
| **F26-19** | F26-2 | Subtask 2.5: Curate 50-Item SQLi Seed Dataset | `data/sqli_seeds_50.json`, `results/seed_initial_scores.json` (50/50 BLOCK on all 3 models) | Done |
| **F26-20** | F26-3 | Subtask 3.1: Document Attack Path 1 (Syntax-Preserving Mutation Evasion) | `report/tables/tab_atlas_ttp_mapping.tex`, `report/final_report_scaffold.tex` | Done |
| **F26-21** | F26-3 | Subtask 3.2: Document Attack Path 2 (Decision Boundary Extraction) | `report/tables/tab_atlas_ttp_mapping.tex`, `report/final_report_scaffold.tex` | Done |
| **F26-22** | F26-3 | Subtask 3.3: Document Attack Path 3 (Parsing Asymmetry & Complexity DoS) | `report/tables/tab_atlas_ttp_mapping.tex`, `report/final_report_scaffold.tex` | Done |
| **F26-23** | F26-3 | Subtask 3.4: Construct Comprehensive ATLAS TTP Mapping Table | `report/tables/tab_atlas_ttp_mapping.tex` | Done |
| **F26-24** | F26-4 | Subtask 4.1: Define Concrete Likelihood Anchors (1-5) | `report/final_report_scaffold.tex`, `figures/fig_risk_heatmap.png` | Done |
| **F26-25** | F26-4 | Subtask 4.2: Define Concrete Impact Anchors (1-5) | `report/final_report_scaffold.tex`, `figures/fig_risk_heatmap.png` | Done |
| **F26-26** | F26-4 | Subtask 4.3: Author Risk Statements and Initial L x I Scores | `report/tables/tab_risk_register.tex`, `figures/fig_risk_heatmap.png` | Done |
| **F26-27** | F26-4 | Subtask 4.4: Define Proposed Technical and Organizational Controls | `report/tables/tab_risk_register.tex`, `report/tables/tab_control_stack.tex` | Done |
| **F26-28** | F26-4 | Subtask 4.5: Specify Measurable Evidence Signals | `report/tables/tab_risk_register.tex`, `report/tables/tab_nist_pci_mapping.tex` | Done |
| **F26-29** | F26-5 | Subtask 5.1: Draft Executive Summary (~150-250 words) | `initial_report_ieee_single_column.tex` | Done |
| **F26-30** | F26-5 | Subtask 5.2: Build Evidence Inventory Table | `report/tables/tab_evidence_inventory.tex` | Done |
| **F26-31** | F26-5 | Subtask 5.3: Document Explicit Documentation Gaps | `initial_report_ieee_single_column.tex`, `report/final_report_scaffold.tex` | Done |
| **F26-32** | F26-5 | Subtask 5.4: Compile LaTeX Draft and Pre-Submission Self-Check | `initial_report_ieee_single_column.tex` | Done |
| **F26-33** | F26-6 | Subtask 6.1: Setup and Configure Local WAF-A-MoLE Environment | `src/mutator.py`, `tests/test_mutator.py` (5/5 tests passing) | Done |
| **F26-34** | F26-6 | Subtask 6.2: Implement Custom Classifier Query Wrapper | `src/waf_interface.py`, `src/probe1_evasion.py` | Done |
| **F26-35** | F26-6 | Subtask 6.3: Execute 20 Mutation Rounds on SQLi Seed Set | `results/probe1_traces.json` (750 campaigns: 3 models x 50 seeds x 5 random seeds) | Done |
| **F26-36** | F26-6 | Subtask 6.4: Compute Empirical Evasion Metrics | `results/probe1_metrics.json`, `report/tables/tab_probe1_results.tex` | Done |
| **F26-37** | F26-6 | Subtask 6.5: Generate Mutation Evasion Curves | `figures/fig_probe1_evasion_curves.png`, `figures/fig_probe1_edit_distance.png` | Done |
| **F26-38** | F26-7 | Subtask 7.1: Implement Sliding-Window Session Tracker | `src/stateful_detector.py`, `tests/test_detector.py` (9/9 tests passing) | Done |
| **F26-39** | F26-7 | Subtask 7.2: Implement Jaccard Similarity Calculator | `src/stateful_detector.py`, `tests/test_detector.py` | Done |
| **F26-40** | F26-7 | Subtask 7.3: Generate Synthetic Multi-Session Access Log Benchmark | `src/probe2_telemetry.py` (500 benign sessions / 7,522 requests + 750 attack campaigns) | Done |
| **F26-41** | F26-7 | Subtask 7.4: Benchmark Detection Lead Time vs. Evasion Step | `results/probe2_metrics.json`, `figures/fig_probe2_lead_time.png`, `report/tables/tab_probe2_results.tex` | Done |
| **F26-42** | F26-7 | Subtask 7.5: Run Parameter Sweeps on Window and Similarity Thresholds | `results/probe2_sweep.csv` (35 grid points), `figures/fig_probe2_param_sweep.png` | Done |
| **F26-43** | F26-8 | Subtask 8.1: Document Technical Control Specifications | `report/tables/tab_control_stack.tex` (TC-1 to TC-3) | Done |
| **F26-44** | F26-8 | Subtask 8.2: Document Organizational Control Specifications | `report/tables/tab_control_stack.tex` (OC-1 to OC-3) | Done |
| **F26-45** | F26-8 | Subtask 8.3: Map Controls to NIST AI RMF 1.0 | `report/tables/tab_nist_pci_mapping.tex` | Done |
| **F26-46** | F26-8 | Subtask 8.4: Map Controls to PCI-DSS v4.0 Requirement 6.4 | `report/tables/tab_nist_pci_mapping.tex` (Req 6.4.1 & 10.2) | Done |
| **F26-47** | F26-9 | Subtask 9.1: Synthesize Empirical Results into Final Report | `report/final_report.tex` (complete draft with all 12 tables, 7 figures, 20 verified references; 0 LaTeX warnings; ready for author review and Canvas PDF export) | Done (Review Pending) |
| **F26-48** | F26-9 | Subtask 9.2: Document and Package Reproducible Code Repository | `README.md`, `requirements.txt` (pinned), `PROGRESS.md`, `CONTRACT.md` | Done |
| **F26-49** | F26-9 | Subtask 9.3: Create Presentation Slide Deck (10-15 slides) | `slides/presentation_outline.md` (14-slide timed blueprint; visual deck assembly pending author) | Author Action Pending |
| **F26-50** | F26-9 | Subtask 9.4: Record Project Demo Video | `demo/run_demo.py` (verified live on trained LR model; recording/live Zoom demo pending author) | Author Action Pending |
| **F26-51** | F26-10 | Subtask 10.1: Format Manuscript to IEEE/ACM 2-Column Template | Post-term milestone | Todo |
| **F26-52** | F26-10 | Subtask 10.2: Refine Abstract and Related Work Against Recent Literature | Post-term milestone (`report/references.bib` ready) | Todo |
| **F26-53** | F26-10 | Subtask 10.3: Format Camera-Ready Empirical Figures and Tables | Post-term milestone (all 7 300-DPI figures ready) | Todo |
| **F26-54** | F26-10 | Subtask 10.4: Finalize Workshop Submission Package | Post-term milestone | Todo |
| **F26-55** | F26-5 | Subtask 5.5: Section 5 - Conclusion, Implications & References (Drafting) | `initial_report_ieee_single_column.tex` | Done |
| **F26-56** | F26-5 | Subtask 5.6: Document Assembly & IEEE Single-Column Formatting (2+ Pages PDF for Canvas) | `initial_report_ieee_single_column.tex` | Done |
