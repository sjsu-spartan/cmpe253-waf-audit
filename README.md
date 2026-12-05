# CMPE 253 Track A: Cloudflare ML WAF Governance Audit & Stateful Telemetry Threat Mapping

**Author:** Pramod Kumar Yadav (San Jose State University, CMPE 253 Sec 01: AI Threat Intelligence)  
**Track:** Track A (Governance Audit and Threat Mapping)

---

## Offline Safety Guardrail

All experiments, model training, mutation stress testing, and telemetry replay in this repository run **100% offline** on local compute using public benchmark data and local scikit-learn surrogate classifiers. This repository never probes, queries, or interacts with live Cloudflare infrastructure or any third-party production endpoint. The only network access in the entire pipeline is the optional one-time download of the public CSIC 2010 HTTP dataset raw text files in `src/download_csic.py`.

---

## Dataset and Tool Attribution

1. **CSIC 2010 HTTP Dataset:** C. Torrano-Gimenez, A. Perez-Villegas, and G. Alvarez Maranon, "HTTP Dataset CSIC 2010," Information Security Institute (ISI), Spanish National Research Council (CSIC), 2010.
2. **WAF-A-MoLE Mutation Operators:** A. Valenza, L. Demetrio, G. Costa, and L. Verderame, "WAF-A-MoLE: An adversarial tool for assessing ML-based WAFs," *SoftwareX*, vol. 11, p. 100481, 2020 (building on SQLi grammar mutation operators from Appelt et al., ISSTA 2014).
3. **OWASP ModSecurity CRS Reference Patterns:** OWASP Foundation, ModSecurity Core Rule Set v3.3.x, 2022.

---

## Deterministic Reproducibility Settings

- Dataset deduplication and stratified split (70/15/15): `DATA_SEED = 42`
- Bootstrap confidence intervals (1,000 resamples, 95% CI): `DATA_SEED = 42`
- Probe 1 adversarial mutation search (20 rounds x 50 SQLi seeds): `MUTATION_SEEDS = [0, 1, 2, 3, 4]`
- Probe 2 benign browsing session simulation and telemetry replay: `TRAFFIC_SEEDS = [0, 1, 2, 3, 4]`

---

## Repository Structure

```text
cmpe253-waf-audit/
├── DATA_REFERENCE.md                # CSIC 2010 raw file SHA-256 hashes and derived artifact map
├── README.md                        # Reproducible execution guide
├── requirements.txt                 # Pinned Python 3.12 dependencies
├── data/
│   └── sqli_seeds_50.json           # 50 curated, sqlparse-validated SQLi seeds (6 categories)
├── results/                         # Compact JSON/CSV empirical metrics
├── figures/                         # 300-DPI governance and empirical publication figures
├── src/
│   ├── download_csic.py             # Step 1: Download public CSIC 2010 raw files
│   ├── preprocess_csic.py           # Step 2: Normalize, deduplicate, and split CSIC 2010
│   ├── sqli_seeds.py                # Step 3: Curate and sqlparse-validate 50 SQLi seeds
│   ├── waf_interface.py             # Shared SurrogateWAF interface and Attack Score (1 to 99)
│   ├── train_surrogates.py          # Step 4: Train LR/RF/GBDT surrogates + clean ROC/PR
│   ├── mutator.py                   # Offline WAF-A-MoLE syntax-preserving SQLi operators
│   ├── probe1_evasion.py            # Step 5: Run Probe 1 (50 seeds x 5 random seeds x 20 rounds)
│   ├── stateful_detector.py         # Sliding-window Jaccard + multi-signal (URI, JA4) engine
│   ├── probe2_telemetry.py          # Step 6: Run Probe 2 lead-time benchmark and 2D grid sweep
│   ├── generate_governance_figs.py  # Step 7: Render Architecture and Risk Heat Map (300 DPI)
│   ├── export_latex_tables.py       # Step 8: Export empirical JSON results into LaTeX tables
│   └── build_docx_report.py         # Step 9: Generate formatted Word report (report/final_report.docx)
├── tests/
│   ├── test_mutator.py              # Unit tests for SQLi syntax preservation and determinism
│   └── test_detector.py             # Unit tests for sliding window, Jaccard, and JA4 correlation
├── demo/
│   ├── run_demo.py                  # Terminal demo, about 14 s at --delay 0.35 per scenario
│   ├── demo_showcase.py             # 4-act workbench (about 4 min 45 sec of pauses, 15 s with --fast)
│   ├── run_waf_audit.sh             # Launcher for the workbench, creates .venv if missing
│   └── record_demo.sh               # Two-scenario replay launcher, creates .venv if missing
└── report/
    ├── final_report.tex             # IEEE single-column, 12pt double-spaced Final Report source
    ├── final_report.pdf             # Compiled LaTeX PDF report
    ├── final_report.docx            # Formatted Word report (16pt title, 14pt sections, 12pt body)
    ├── references.bib               # Verified IEEE BibTeX bibliography (20 entries)
    └── tables/*.tex                 # Governance tables and empirical result tables
```

---

## End-to-End Execution Order

Create a repo-local virtual environment (Python 3.12 or newer) and run all commands from the repository root:

```bash
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python -r requirements.txt
```

1. Download and preprocess CSIC 2010 (deduplicated 70/15/15 split, seed 42):

```bash
.venv/bin/python src/download_csic.py
.venv/bin/python src/preprocess_csic.py
```

2. Generate and validate the 50 SQLi benchmark seeds, train surrogates, and run both probes:

```bash
.venv/bin/python src/sqli_seeds.py
.venv/bin/python src/train_surrogates.py
.venv/bin/python src/probe1_evasion.py
.venv/bin/python src/probe2_telemetry.py
```

3. Generate governance figures, LaTeX tables, and both PDF and Word reports:

```bash
.venv/bin/python src/generate_governance_figs.py
.venv/bin/python src/export_latex_tables.py
tectonic report/final_report.tex
.venv/bin/python src/build_docx_report.py
```

4. Run unit tests and offline terminal demos:

```bash
.venv/bin/python -m pytest tests/ -v
.venv/bin/python demo/run_demo.py --model logistic_regression --seed-idx 0
.venv/bin/python demo/run_demo.py --model random_forest --seed-idx 2 --proxy-rotation
./demo/run_waf_audit.sh --fast
```

---

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
