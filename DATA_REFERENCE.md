# External Data and Large-Artifact Archive Reference

Large raw corpora, trained scikit-learn checkpoints, and multi-megabyte raw query traces are intentionally excluded from git via `.gitignore` to keep the repository lightweight. Every excluded artifact is deterministically reproducible or archived externally.

## 1. Raw CSIC 2010 HTTP Dataset (`data/raw/`, 53 MB)

**Citation:** C. Torrano-Gimenez, A. Perez-Villegas, and G. Alvarez, "A dataset for web application security," *International Conference on Information Security and Assurance (ISA)*, Springer, 2010, pp. 30-41.

| File | Size (bytes) | SHA-256 | Upstream Public Mirror |
| :--- | ---: | :--- | :--- |
| `normalTrafficTraining.txt` | 20,148,988 | `d51de812d9201ef2b173b6ae3e3e740c309047ac85545c06c51d6fb1ddbc1e63` | `https://raw.githubusercontent.com/msudol/Web-Application-Attack-Datasets/master/OriginalDataSets/csic_2010/normalTrafficTraining.txt` |
| `normalTrafficTest.txt` | 20,151,204 | `f05dfc312d5d14fd1ed8371de27a9e4deab3dc09265f5d7f9df2643df8385089` | `https://raw.githubusercontent.com/msudol/Web-Application-Attack-Datasets/master/OriginalDataSets/csic_2010/normalTrafficTest.txt` |
| `anomalousTrafficTest.txt` | 15,734,523 | `12fa4f0d496ceb859bb2652abf7f0f0ed8c59e1d9ce501b8a9a0ef38a625c046` | `https://raw.githubusercontent.com/msudol/Web-Application-Attack-Datasets/master/OriginalDataSets/csic_2010/anomalousTrafficTest.txt` |

### Cloud Archive Locations
- **ProtonDrive Mirror (Synced):** `Study/FA26_CMPE_253_Sec_01_AI_Threat_Intel/project/data/raw/`
- **Google Drive Archive:** `[UPLOAD project/data/raw/ AND PASTE GOOGLE DRIVE FOLDER URL HERE]` (Google Drive Desktop is not mounted locally on this machine; upload the 3 files above via Drive web UI and record the folder link here.)

## 2. Regenerable Derived Artifacts (Excluded from Git)

| Artifact | Size | Regeneration Command |
| :--- | ---: | :--- |
| `data/raw/*.txt` | 53 MB | `python src/download_csic.py` |
| `data/csic_{train,val,test,benign_test}.csv` | 17 MB | `python src/preprocess_csic.py` |
| `data/sqli_seeds_50.json` | 12 KB | `python src/sqli_seeds.py` |
| `models/{vectorizer,logistic_regression,random_forest,gbdt}.joblib` | 34 MB | `python src/train_surrogates.py` |
| `results/probe1_traces.json` | 35 MB | `python src/probe1_evasion.py --candidates-per-round 4` |

All compact empirical summaries (`results/baseline_metrics.json`, `results/seed_initial_scores.json`, `results/probe1_metrics.json`, `results/probe2_metrics.json`, `results/probe2_sweep.csv`), figures (`figures/*.png`), LaTeX tables (`report/tables/*.tex`), and scripts are tracked directly in git.
