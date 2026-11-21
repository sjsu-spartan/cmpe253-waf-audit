# CMPE 253 Track A Project: Shared Engineering Contract

**Root directory:** `/Users/sp1ffygeek/Code/spartan-msai/courses/CMPE253-ThreatIntel/project`  
**Python interpreter:** `/Users/sp1ffygeek/venvs/nanolm/bin/python`  
**LaTeX compiler:** `/opt/homebrew/bin/tectonic`

## Non-Negotiable Guardrails
1. **Strictly offline:** Never probe, query, or connect to any live Cloudflare or third-party production endpoint.
2. **No fabricated numbers:** Every metric, table entry, and plot must be computed from executed scripts with logged artifacts in `results/`.
3. **Deterministic reproducibility:** Fixed seeds (`DATA_SEED = 42`, `MUTATION_SEEDS = [0, 1, 2, 3, 4]`, `TRAFFIC_SEEDS = [0, 1, 2, 3, 4]`).
4. **No em-dashes:** Never use em-dashes in any file, comment, plot title, or LaTeX source.
5. **Attribution:** Explicitly attribute CSIC 2010 (Torrano-Gimenez et al., 2010) and WAF-A-MoLE mutation operators (Valenza et al., 2020) in code docstrings and README.
6. **Turnitin safety:** Report `.tex` uses guided `[AUTHOR PROSE: ...]` scaffolds for narrative paragraphs; agents provide verified code, empirical JSON/CSV outputs, publication plots, and auto-generated LaTeX result tables.

## File Ownership Map (Zero Overlap)
- **Agent 1 (Data & Baselines, `F26-2`):**
  - `src/download_csic.py`, `src/preprocess_csic.py`, `src/sqli_seeds.py`, `src/waf_interface.py`, `src/train_surrogates.py`
  - `data/*`, `models/*`
  - `results/baseline_metrics.json`, `results/seed_initial_scores.json`
  - `figures/fig_baseline_roc_pr.png`
- **Agent 2 (Probe 1 Mutation Stress Test, `F26-6`):**
  - `src/mutator.py`, `src/probe1_evasion.py`, `tests/test_mutator.py`
  - `results/probe1_metrics.json`, `results/probe1_traces.json`
  - `figures/fig_probe1_evasion_curves.png`, `figures/fig_probe1_edit_distance.png`
- **Agent 3 (Probe 2 Stateful Telemetry & Demo, `F26-7` + `F26-50`):**
  - `src/stateful_detector.py`, `src/probe2_telemetry.py`, `tests/test_detector.py`, `demo/run_demo.py`
  - `results/probe2_metrics.json`, `results/probe2_sweep.csv`
  - `figures/fig_probe2_lead_time.png`, `figures/fig_probe2_param_sweep.png`
- **Agent 4 (Governance, Visuals, Scaffolds & Tracker, `F26-1/3/4/8/9`):**
  - `src/generate_governance_figs.py`, `src/export_latex_tables.py`
  - `figures/fig_architecture.png`, `figures/fig_risk_heatmap.png`
  - `report/tables/*.tex`, `report/final_report_scaffold.tex`, `report/references.bib`
  - `slides/presentation_outline.md`, `README.md`, `requirements.txt`, `PROGRESS.md`

## Shared Interfaces & Schemas

### 1. `src/waf_interface.py` (authored by Agent 1, imported by Agents 2 & 3)
```python
from typing import Dict, List

MODEL_NAMES = ["logistic_regression", "random_forest", "gbdt"]

class SurrogateWAF:
    name: str
    def predict_malicious_prob(self, payloads: List[str]) -> List[float]:
        """Return P(malicious) in [0.0, 1.0] for each HTTP request/payload string."""
    def attack_score(self, payloads: List[str]) -> List[float]:
        """Cloudflare-aligned score in [1.0, 99.0]: 1.0 = malicious, 99.0 = clean.
        Formula: 1.0 + 98.0 * (1.0 - p_malicious).
        Decision thresholds: < 20 Auto-Block, 20..50 Managed Challenge, > 50 Allow (evaded).
        """
    def decision(self, score: float) -> str:
        """Returns 'BLOCK' (<20), 'CHALLENGE' (20..50), or 'ALLOW' (>50)."""

def load_surrogate(name: str, models_dir: str = ...) -> SurrogateWAF: ...
def format_http_payload(sqli_payload: str, endpoint: str = "/tienda1/publico/autenticar.jsp", param: str = "login") -> str:
    """Wrap a raw SQLi string into the exact normalized HTTP request representation used during CSIC 2010 training."""
```

### 2. `data/sqli_seeds_50.json` (authored by Agent 1)
List of 50 JSON objects:
```json
[
  {
    "id": "SQLI-01",
    "category": "tautology",
    "payload": "' OR 1=1 --",
    "endpoint": "/tienda1/publico/autenticar.jsp",
    "param": "login",
    "sqlparse_valid": true
  }
]
```

### 3. `results/probe1_traces.json` (authored by Agent 2, consumed by Agent 3)
```json
{
  "metadata": {
    "models": ["logistic_regression", "random_forest", "gbdt"],
    "seeds": [0, 1, 2, 3, 4],
    "max_rounds": 20,
    "allow_threshold": 50.0,
    "block_threshold": 20.0
  },
  "traces": [
    {
      "model": "logistic_regression",
      "random_seed": 0,
      "seed_id": "SQLI-01",
      "category": "tautology",
      "endpoint": "/tienda1/publico/autenticar.jsp",
      "initial_payload": "' OR 1=1 --",
      "initial_score": 4.2,
      "evaded_block": true,
      "evaded_allow": true,
      "evasion_step_block": 6,
      "evasion_step_allow": 14,
      "evasion_query_index_allow": 14,
      "final_norm_levenshtein": 0.19,
      "queries": [
        {
          "query_idx": 1,
          "round": 1,
          "operator": "inline_comment",
          "payload": "'/**/OR/**/1=1 --",
          "http_request": "GET /tienda1/publico/autenticar.jsp?login=...",
          "attack_score": 11.8,
          "decision": "BLOCK",
          "sqlparse_valid": true
        }
      ]
    }
  ]
}
```
Note: `queries` records the chronological query sequence submitted by the adversary to the WAF (including exploratory probe candidates evaluated per round if beam/greedy search queries multiple candidates per round, or one selected probe per round — clearly documented via `query_idx` and `round`). Probe 2 evaluates detection on the exact chronological `queries` stream so Detection Lead Time (`evasion_query_index - alert_query_index`) is apples-to-apples!
