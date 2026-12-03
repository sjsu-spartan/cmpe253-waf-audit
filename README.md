# CMPE 253 Track A Project: Cloudflare ML WAF Governance Audit & Stateful Telemetry Threat Mapping

**Author:** Pramod Yadav (San Jose State University, CMPE 253 Sec 01: AI Threat Intelligence)  
**Track:** Track A (Governance Audit and Threat Mapping)

---

## Non-Negotiable Offline Guardrail

All experiments, model training, mutation stress-testing, and telemetry replay in this repository run **100% offline** on local compute using public benchmark data and local scikit-learn surrogate classifiers. **This repository never probes, queries, or interacts with live Cloudflare infrastructure or any third-party production endpoint.** The only network access in the entire pipeline is the optional one-time download of the public CSIC 2010 HTTP dataset raw text files in `src/download_csic.py`.

---

## Dataset & Tool Attribution

1. **CSIC 2010 HTTP Dataset:** C. Torrano-Gimenez, A. Perez-Villegas, and G. Alvarez, "A dataset for web application security," in *International Conference on Information Security and Assurance*, Springer, 2010, pp. 30 to 41.
2. **WAF-A-MoLE Mutation Operators:** A. Valenza, L. Demetrio, G. Costa, and L. Verderame, "WAF-A-MoLE: An adversarial tool for assessing ML-based WAFs," *SoftwareX*, vol. 11, p. 100481, 2020 (building on SQLi grammar mutation operators from Appelt et al., ISSTA 2014).
3. **OWASP ModSecurity CRS Reference Patterns:** OWASP Foundation, ModSecurity Core Rule Set v3.3.x, 2022.

---

## Deterministic Reproducibility Settings

- Dataset deduplication & stratified split (70/15/15): `DATA_SEED = 42`
- Bootstrap confidence intervals (1,000 resamples, 95% CI): `DATA_SEED = 42`
- Probe 1 adversarial mutation search (20 rounds x 50 SQLi seeds): `MUTATION_SEEDS = [0, 1, 2, 3, 4]`
- Probe 2 benign browsing session simulation & telemetry replay: `TRAFFIC_SEEDS = [0, 1, 2, 3, 4]`

---

## Repository Structure

```text
project/
├── CONTRACT.md                      # Shared schemas, seeds, and agent file ownership map
├── PROGRESS.md                      # 56-issue Linear tracker (F26-1 to F26-56) mapped to files
├── README.md                        # This reproducible execution guide
├── requirements.txt                 # Python dependencies
├── data/                            # CSIC 2010 raw/processed CSVs and 50 SQLi seeds
├── models/                          # Serialized TF-IDF vectorizer and LR/RF/GBDT surrogates
├── results/                         # Verified JSON/CSV empirical metrics and mutation traces
├── figures/                         # 300-DPI governance and empirical publication figures
├── src/
│   ├── download_csic.py             # Step 1: Download public CSIC 2010 raw files
│   ├── preprocess_csic.py           # Step 2: Normalize, deduplicate, and split CSIC 2010
│   ├── sqli_seeds.py                # Step 3: Curate & sqlparse-validate 50 SQLi seeds
│   ├── waf_interface.py             # Shared SurrogateWAF interface & Attack Score (1 to 99)
│   ├── train_surrogates.py          # Step 4: Train LR/RF/GBDT surrogates + clean ROC/PR
│   ├── mutator.py                   # Offline WAF-A-MoLE syntax-preserving SQLi operators
│   ├── probe1_evasion.py            # Step 5: Run Probe 1 (50 seeds x 5 random seeds x 20 rounds)
│   ├── stateful_detector.py         # Sliding-window Jaccard + multi-signal (URI, JA4) engine
│   ├── probe2_telemetry.py          # Step 6: Run Probe 2 lead-time benchmark & 2D grid sweep
│   ├── generate_governance_figs.py  # Step 7: Render Architecture & Risk Heat Map (300 DPI)
│   └── export_latex_tables.py       # Step 8: Export empirical JSON results into LaTeX tables
├── tests/
│   ├── test_mutator.py              # Unit tests for SQLi syntax preservation & determinism
│   └── test_detector.py             # Unit tests for sliding window, Jaccard, and JA4 correlation
├── demo/
│   ├── run_demo.py                  # Terminal demo, about 14 s at --delay 0.35 per scenario
│   ├── demo_showcase.py             # 4-act workbench (about 4 min 45 sec of pauses, 15 s with --fast)
│   ├── run_waf_audit.sh             # Launcher for the workbench, creates .venv if missing
│   └── record_demo.sh               # Two-scenario replay launcher, creates .venv if missing
├── slides/
│   └── presentation_outline.md      # 14-slide presentation plan (20m talk + 5m live demo)
└── report/
    ├── final_report_scaffold.tex    # IEEE single-column, 12pt double-spaced Final Report scaffold
    ├── references.bib               # Verified IEEE BibTeX bibliography (19 entries)
    └── tables/*.tex                 # Governance tables + auto-generated empirical result tables
```

---

## End-to-End Execution Order

Create a repo-local virtual environment (Python 3.12 or newer, because `requirements.txt` pins numpy 2.5.x) and run everything from the `project/` directory:

```bash
uv venv .venv --python 3.12
uv pip install --python .venv/bin/python -r requirements.txt
export PYTHON=.venv/bin/python
```

`.venv/` is gitignored. `demo/run_waf_audit.sh` creates this environment automatically if it is missing, but it still needs the data, models, and results from steps 1 to 5 below.

```bash
# 1. Download & preprocess CSIC 2010 (deduplicated 70/15/15 split, seed=42)
$PYTHON src/download_csic.py   # if Python fails with CERTIFICATE_VERIFY_FAILED, fetch the 3 files with curl into data/raw/ (URLs are in src/download_csic.py)
$PYTHON src/preprocess_csic.py

# 2. Generate and sqlparse-validate the 50 SQLi benchmark seeds
$PYTHON src/sqli_seeds.py

# 3. Train surrogate ML WAF classifiers (LR, RF, GBDT) and score baseline & seeds
$PYTHON src/train_surrogates.py

# 4. Run Probe 1: Adversarial SQLi Mutation Stress Test (50 seeds x 5 random seeds x 20 rounds, 4 candidates per round)
$PYTHON src/probe1_evasion.py

# 5. Run Probe 2: Stateful Sliding-Window Telemetry Benchmark, Benign FPR & 2D Sweep
$PYTHON src/probe2_telemetry.py

# 6. Generate 300-DPI Governance Figures (Architecture Pipeline & L x I Risk Heat Map)
$PYTHON src/generate_governance_figs.py

# 7. Auto-populate LaTeX empirical tables from results/*.json
$PYTHON src/export_latex_tables.py

# 8. Execute unit tests
$PYTHON -m pytest tests/ -v

# 9. Run the live terminal demo (single-IP and rotating proxy modes; about 14 s each at the default --delay 0.35, about 36 s at --delay 1.0)
$PYTHON demo/run_demo.py --model logistic_regression --seed-idx 0
$PYTHON demo/run_demo.py --model random_forest --seed-idx 2 --proxy-rotation

# 9b. Run the 4-act WAF audit workbench (needs data/, models/, results/probe1_traces.json)
./demo/run_waf_audit.sh --fast   # about 15 sec dry run; omit --fast for full pacing (about 4 min 45 sec of pauses)

# 10. Compile the Final Report LaTeX scaffold (verify zero errors; do not track PDFs in git)
cd report && /opt/homebrew/bin/tectonic final_report_scaffold.tex
```

To lock exact environment versions into `requirements.txt` after installing:

```bash
uv pip freeze --python .venv/bin/python | grep -iE '^(numpy|pandas|scikit-learn|scipy|joblib|matplotlib|sqlparse|pytest)==' > requirements.txt
```
