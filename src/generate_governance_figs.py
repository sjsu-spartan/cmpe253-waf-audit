"""Generate publication-grade governance figures for CMPE 253 Track A audit.

Produces two 300-DPI figures:
1. figures/fig_architecture.png: Cloudflare ML WAF edge inspection pipeline
   and proposed stateful telemetry plus dual-engine AST fallback layer.
2. figures/fig_risk_heatmap.png: 5x5 Likelihood x Impact (L x I) Risk Heat Map
   showing Initial -> Residual risk transitions for R1 through R6.

Strictly offline; uses only matplotlib.
"""

from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Rectangle


PROJECT_ROOT = Path(__file__).resolve().parent.parent
FIGURES_DIR = PROJECT_ROOT / "figures"


def _draw_box(
    ax,
    x,
    y,
    w,
    h,
    title,
    body_lines,
    facecolor="#F8FAFC",
    edgecolor="#1B365D",
    title_bg=None,
    title_color="#1B365D",
    body_color="#2D3748",
    lw=1.6,
    title_size=9.2,
    body_size=7.8,
    rounding=0.12,
    zorder=3,
):
    """Draw a rounded card box with an optional colored header strip."""
    box = FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle=f"round,pad=0.02,rounding_size={rounding}",
        facecolor=facecolor,
        edgecolor=edgecolor,
        linewidth=lw,
        zorder=zorder,
    )
    ax.add_patch(box)

    if title_bg is not None:
        header_h = min(0.42, h * 0.34)
        header = FancyBboxPatch(
            (x, y + h - header_h),
            w,
            header_h,
            boxstyle=f"round,pad=0.02,rounding_size={rounding}",
            facecolor=title_bg,
            edgecolor=edgecolor,
            linewidth=lw * 0.85,
            zorder=zorder + 1,
        )
        ax.add_patch(header)
        ax.text(
            x + w / 2.0,
            y + h - header_h / 2.0,
            title,
            ha="center",
            va="center",
            fontsize=title_size,
            fontweight="bold",
            color="#FFFFFF",
            zorder=zorder + 2,
        )
        body_center_y = y + (h - header_h) / 2.0
    else:
        ax.text(
            x + w / 2.0,
            y + h - 0.24,
            title,
            ha="center",
            va="center",
            fontsize=title_size,
            fontweight="bold",
            color=title_color,
            zorder=zorder + 2,
        )
        body_center_y = y + (h - 0.38) / 2.0

    if body_lines:
        body_text = "\n".join(body_lines)
        ax.text(
            x + w / 2.0,
            body_center_y,
            body_text,
            ha="center",
            va="center",
            fontsize=body_size,
            color=body_color,
            linespacing=1.34,
            zorder=zorder + 2,
        )


def _draw_arrow(
    ax,
    start,
    end,
    color="#1B365D",
    lw=1.7,
    rad=0.0,
    style="-|>",
    linestyle="-",
    mutation_scale=13,
    zorder=4,
):
    """Draw a clean directional connector arrow."""
    arrow = FancyArrowPatch(
        start,
        end,
        connectionstyle=f"arc3,rad={rad}",
        arrowstyle=style,
        color=color,
        linewidth=lw,
        linestyle=linestyle,
        mutation_scale=mutation_scale,
        zorder=zorder,
    )
    ax.add_patch(arrow)


def generate_architecture_diagram(output_path: Path) -> None:
    """Render Figure 1: Cloudflare ML WAF pipeline and proposed stateful layer."""
    fig, ax = plt.subplots(figsize=(12.8, 7.6), dpi=300)
    ax.set_xlim(0, 12.6)
    ax.set_ylim(0, 7.55)
    ax.axis("off")
    fig.patch.set_facecolor("#FFFFFF")

    # Main Title & Subtitle
    ax.text(
        6.3,
        7.26,
        "Cloudflare ML WAF Edge Inspection Pipeline and Proposed Stateful Telemetry Layer",
        ha="center",
        va="center",
        fontsize=12.6,
        fontweight="bold",
        color="#0F172A",
    )
    ax.text(
        6.3,
        6.95,
        "Track A Audit Boundary: Stateless Per-Request ML Scoring (Top) Augmented with Stateful Sequence Telemetry and Dual-Engine AST Fallback (Bottom)",
        ha="center",
        va="center",
        fontsize=8.3,
        color="#475569",
    )

    # Outer Audit Scope Container for Existing Stateless Edge Pipeline
    stateless_frame = FancyBboxPatch(
        (0.25, 3.82),
        12.10,
        2.86,
        boxstyle="round,pad=0.04,rounding_size=0.16",
        facecolor="#F8FAFC",
        edgecolor="#94A3B8",
        linewidth=1.3,
        linestyle="--",
        zorder=1,
    )
    ax.add_patch(stateless_frame)
    ax.text(
        0.42,
        6.50,
        "AUDITED EDGE INSPECTION PIPELINE (STATELESS PER-REQUEST ML SCORING)",
        ha="left",
        va="center",
        fontsize=8.0,
        fontweight="bold",
        color="#334155",
        zorder=2,
    )

    # Top-row pipeline stages
    y_top = 4.46
    h_top = 1.72

    _draw_box(
        ax,
        0.42,
        y_top,
        1.78,
        h_top,
        "Ingress HTTP(S)",
        [
            "URI, Query Params",
            "Headers, POST Body",
            "Client IP & TLS",
            "ClientHello",
        ],
        facecolor="#EEF2FF",
        edgecolor="#3730A3",
        title_bg="#3730A3",
        body_size=7.6,
    )

    _draw_box(
        ax,
        2.56,
        y_top,
        2.05,
        h_top,
        "1. Edge Ingestion",
        [
            "Anycast Edge Proxy",
            "TLS Fingerprint (JA3/JA4)",
            "IP Reputation Lookup",
            "RFC HTTP Normalization",
        ],
        facecolor="#FFFFFF",
        edgecolor="#1B365D",
        title_bg="#1B365D",
        body_size=7.6,
    )

    _draw_box(
        ax,
        4.97,
        y_top,
        2.05,
        h_top,
        "2. Tokenization",
        [
            "Char n-grams (2 to 5)",
            "TF-IDF Word Tokens",
            "Character Entropy",
            "Payload Length Stats",
        ],
        facecolor="#FFFFFF",
        edgecolor="#1B365D",
        title_bg="#1B365D",
        body_size=7.6,
    )

    _draw_box(
        ax,
        7.38,
        y_top,
        2.08,
        h_top,
        "3. ML Attack Score",
        [
            "Ensemble Classifiers",
            "(LR / RF / GBDT Surrogates)",
            "Score: 1 (Malicious)",
            "to 99 (Clean)",
        ],
        facecolor="#FFFFFF",
        edgecolor="#1B365D",
        title_bg="#1B365D",
        body_size=7.6,
    )

    gw_x, gw_y, gw_w, gw_h = 9.82, 4.00, 2.36, 2.26
    _draw_box(
        ax,
        gw_x,
        gw_y,
        gw_w,
        gw_h,
        "4. Decision Gateway",
        [],
        facecolor="#FFFFFF",
        edgecolor="#1B365D",
        title_bg="#1B365D",
    )

    tiers = [
        (gw_y + 1.24, "Score < 20: Auto-Block (403)", "#FEE2E2", "#B91C1C", "#7F1D1D"),
        (gw_y + 0.68, "Score 20 to 50: Challenge", "#FEF3C7", "#B45309", "#78350F"),
        (gw_y + 0.12, "Score > 50: Allow to Origin", "#DCFCE7", "#15803D", "#14532D"),
    ]
    for ty, label, bg, ec, tc in tiers:
        pill = FancyBboxPatch(
            (gw_x + 0.12, ty),
            gw_w - 0.24,
            0.44,
            boxstyle="round,pad=0.02,rounding_size=0.08",
            facecolor=bg,
            edgecolor=ec,
            linewidth=1.1,
            zorder=5,
        )
        ax.add_patch(pill)
        ax.text(
            gw_x + gw_w / 2.0,
            ty + 0.22,
            label,
            ha="center",
            va="center",
            fontsize=7.4,
            fontweight="bold",
            color=tc,
            zorder=6,
        )

    # Horizontal arrows between top stages
    mid_y = y_top + h_top / 2.0
    _draw_arrow(ax, (2.22, mid_y), (2.54, mid_y))
    _draw_arrow(ax, (4.63, mid_y), (4.95, mid_y))
    _draw_arrow(ax, (7.04, mid_y), (7.36, mid_y))
    _draw_arrow(ax, (9.48, mid_y), (9.80, mid_y))

    # Annotation highlighting stateless vulnerability gap (auto-sized bbox for clean padding)
    ax.text(
        7.22,
        4.11,
        "Audit Finding: Stateless scoring vulnerable to syntax-preserving mutations (R1, R2)",
        ha="center",
        va="center",
        fontsize=7.0,
        fontweight="bold",
        color="#9F1239",
        bbox=dict(
            boxstyle="round,pad=0.38,rounding_size=0.16",
            facecolor="#FFF1F2",
            edgecolor="#BE123C",
            linewidth=1.1,
        ),
        zorder=6,
    )

    # Bottom Container: Proposed Stateful Telemetry & Dual-Engine Layer
    stateful_frame = FancyBboxPatch(
        (0.25, 0.28),
        12.10,
        2.78,
        boxstyle="round,pad=0.04,rounding_size=0.16",
        facecolor="#F0FDFA",
        edgecolor="#0F766E",
        linewidth=1.7,
        linestyle="-",
        zorder=1,
    )
    ax.add_patch(stateful_frame)
    # Centered in open corridor between left teal arrow (x~1.53) and right amber arrow (x~8.44)
    ax.text(
        4.98,
        2.88,
        "PROPOSED STATEFUL TELEMETRY, MULTI-SIGNAL CORRELATION, AND DUAL-ENGINE FALLBACK LAYER",
        ha="center",
        va="center",
        fontsize=7.6,
        fontweight="bold",
        color="#0F766E",
        zorder=2,
    )

    y_bot = 0.50
    h_bot = 2.06

    _draw_box(
        ax,
        0.45,
        y_bot,
        2.55,
        h_bot,
        "5A. Rolling 60s Window",
        [
            "Per-Session / IP Deque",
            "Window W = 60 seconds",
            "Volume Cap: MAX_REQ = 20",
            "64-bit Token Hash Cache",
            "(Bounded Memory Footprint)",
        ],
        facecolor="#FFFFFF",
        edgecolor="#0F766E",
        title_bg="#0F766E",
        body_size=7.6,
    )

    _draw_box(
        ax,
        3.35,
        y_bot,
        2.75,
        h_bot,
        "5B. Jaccard Similarity",
        [
            "Pairwise Token-Set Overlap:",
            r"$J(P_1, P_2) = |P_1 \cap P_2|\,/\,|P_1 \cup P_2|$",
            r"Alert if $\geq 5$ pairs have $J \geq 0.85$",
            "Catches Mutation Loops Early",
            "(IOC: Reused Template Probing)",
        ],
        facecolor="#FFFFFF",
        edgecolor="#0F766E",
        title_bg="#0F766E",
        body_size=7.5,
    )

    _draw_box(
        ax,
        6.45,
        y_bot,
        2.65,
        h_bot,
        "5C. Multi-Signal JA4",
        [
            "Cross-IP Proxy Rotation Defense",
            "Correlates Requests by:",
            "Target URI + JA4 Fingerprint",
            "Detects Distributed Low-and-Slow",
            "Boundary Extraction (AML.T0024)",
        ],
        facecolor="#FFFFFF",
        edgecolor="#0F766E",
        title_bg="#0F766E",
        body_size=7.5,
    )

    _draw_box(
        ax,
        9.45,
        y_bot,
        2.70,
        h_bot,
        "5D. Dual-Engine AST & SIEM",
        [
            "Ambiguous Tier [20, 50] Routing",
            "Deterministic SQL AST Parser",
            "Flags Syntactic SQLi Discrepancy",
            "Exports Audit Logs to SIEM",
            "(NIST AI RMF / PCI-DSS 10.2)",
        ],
        facecolor="#FFFFFF",
        edgecolor="#0369A1",
        title_bg="#0369A1",
        body_size=7.5,
    )

    # Horizontal arrows inside bottom layer
    mid_yb = y_bot + h_bot / 2.0
    _draw_arrow(ax, (3.02, mid_yb), (3.33, mid_yb), color="#0F766E")
    _draw_arrow(ax, (6.12, mid_yb), (6.43, mid_yb), color="#0F766E")
    _draw_arrow(ax, (9.12, mid_yb), (9.43, mid_yb), color="#0369A1", linestyle="--")

    # Vertical / routed connectors across the middle channel (y = 3.06 to 3.82)
    _draw_arrow(ax, (3.10, y_top - 0.02), (1.15, y_bot + h_bot + 0.04), color="#0F766E", lw=1.6, rad=0.10)
    ax.text(
        2.02,
        3.44,
        "Normalized Request\n+ Client IP / JA4",
        ha="center",
        va="center",
        fontsize=7.3,
        fontweight="bold",
        color="#0F766E",
        bbox=dict(boxstyle="round,pad=0.22", fc="#FFFFFF", ec="#0F766E", lw=0.9),
        zorder=7,
    )

    _draw_arrow(ax, (7.95, y_bot + h_bot + 0.04), (10.35, gw_y - 0.02), color="#B45309", lw=1.8, rad=-0.10)
    ax.text(
        8.80,
        3.44,
        "Early Warning Trigger:\nThrottle / Step-Up Challenge",
        ha="center",
        va="center",
        fontsize=7.3,
        fontweight="bold",
        color="#92400E",
        bbox=dict(boxstyle="round,pad=0.22", fc="#FFFBEB", ec="#B45309", lw=0.9),
        zorder=7,
    )

    _draw_arrow(ax, (11.35, gw_y - 0.02), (11.35, y_bot + h_bot + 0.04), color="#0369A1", lw=1.7)
    ax.text(
        11.35,
        3.44,
        "Score [20, 50]\nAST Inspection",
        ha="center",
        va="center",
        fontsize=7.2,
        fontweight="bold",
        color="#0369A1",
        bbox=dict(boxstyle="round,pad=0.20", fc="#F0F9FF", ec="#0369A1", lw=0.9),
        zorder=7,
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    plt.subplots_adjust(left=0.01, right=0.99, top=0.98, bottom=0.02)
    fig.savefig(output_path, dpi=300, bbox_inches="tight", facecolor="#FFFFFF")
    plt.close(fig)


def generate_risk_heatmap(output_path: Path) -> None:
    """Render Figure 2: 5x5 L x I Risk Heat Map with Initial -> Residual arrows."""
    fig = plt.figure(figsize=(12.6, 6.8), dpi=300)
    gs = fig.add_gridspec(1, 2, width_ratios=[1.24, 1.16], wspace=0.06)
    ax = fig.add_subplot(gs[0, 0])
    ax_leg = fig.add_subplot(gs[0, 1])
    fig.patch.set_facecolor("#FFFFFF")

    def tier_color(score: int) -> str:
        if score <= 5:
            return "#D8F3DC"   # Low (1 to 5)
        if score <= 10:
            return "#FEF3C7"   # Medium (6 to 10)
        if score <= 15:
            return "#FED7AA"   # High (11 to 15)
        return "#FECACA"       # Critical (16 to 25)

    def tier_text_color(score: int) -> str:
        if score <= 5:
            return "#1B4332"
        if score <= 10:
            return "#78350F"
        if score <= 15:
            return "#9A3412"
        return "#7F1D1D"

    # Draw 5x5 grid cells centered at integers 1..5
    for likelihood in range(1, 6):
        for impact in range(1, 6):
            score = likelihood * impact
            rect = Rectangle(
                (likelihood - 0.5, impact - 0.5),
                1.0,
                1.0,
                facecolor=tier_color(score),
                edgecolor="#FFFFFF",
                linewidth=2.6,
                zorder=1,
            )
            ax.add_patch(rect)
            ax.text(
                likelihood + 0.41,
                impact - 0.40,
                str(score),
                ha="right",
                va="bottom",
                fontsize=8.2,
                fontweight="bold",
                color=tier_text_color(score),
                alpha=0.65,
                zorder=2,
            )

    # Risk definitions: (id, init_pos, res_pos, rad, short_name, init_str, res_str)
    # Bezier curvatures verified against cell geometry to avoid label collisions.
    risks = [
        (
            "R1",
            (4.00, 5.00),
            (2.00, 4.00),
            0.16,
            "SQLi Mutation Evasion",
            "4x5=20 (Crit)",
            "2x4=8 (Med)",
        ),
        (
            "R2",
            (3.78, 2.82),
            (2.22, 1.82),
            -0.16,
            "Boundary Extraction",
            "4x3=12 (High)",
            "2x2=4 (Low)",
        ),
        (
            "R3",
            (2.80, 4.20),
            (1.00, 4.14),
            0.18,
            "Parsing Asymmetry",
            "3x4=12 (High)",
            "1x4=4 (Low)",
        ),
        (
            "R4",
            (3.00, 2.86),
            (1.78, 2.18),
            0.12,
            "False Positive Churn",
            "3x3=9 (Med)",
            "2x2=4 (Low)",
        ),
        (
            "R5",
            (4.22, 3.22),
            (2.00, 3.08),
            0.18,
            "Headless / JA4 Spoofing",
            "4x3=12 (High)",
            "2x3=6 (Med)",
        ),
        (
            "R6",
            (3.22, 3.80),
            (1.00, 2.98),
            0.06,
            "Traffic Concept Drift",
            "3x4=12 (High)",
            "1x3=3 (Low)",
        ),
    ]

    line_colors = {
        "R1": "#991B1B",
        "R2": "#1D4ED8",
        "R3": "#6D28D9",
        "R4": "#0F766E",
        "R5": "#B45309",
        "R6": "#334155",
    }

    for rid, p_init, p_res, rad, _, _, _ in risks:
        c = line_colors[rid]
        arrow = FancyArrowPatch(
            p_init,
            p_res,
            connectionstyle=f"arc3,rad={rad}",
            arrowstyle="-|>",
            color=c,
            linewidth=2.0,
            mutation_scale=13,
            shrinkA=13,
            shrinkB=13,
            zorder=4,
        )
        ax.add_patch(arrow)

        ax.scatter(
            p_init[0],
            p_init[1],
            s=420,
            marker="o",
            facecolor=c,
            edgecolor="#FFFFFF",
            linewidth=1.8,
            zorder=5,
        )
        ax.text(
            p_init[0],
            p_init[1],
            rid,
            ha="center",
            va="center",
            fontsize=7.9,
            fontweight="bold",
            color="#FFFFFF",
            zorder=6,
        )

        ax.scatter(
            p_res[0],
            p_res[1],
            s=400,
            marker="s",
            facecolor="#FFFFFF",
            edgecolor=c,
            linewidth=2.0,
            zorder=5,
        )
        ax.text(
            p_res[0],
            p_res[1],
            f"{rid}'",
            ha="center",
            va="center",
            fontsize=7.6,
            fontweight="bold",
            color=c,
            zorder=6,
        )

    ax.set_xlim(0.5, 5.5)
    ax.set_ylim(0.5, 5.5)
    ax.set_aspect("equal")
    ax.set_xticks([1, 2, 3, 4, 5])
    ax.set_xticklabels(
        ["1\nRare", "2\nUnlikely", "3\nPossible", "4\nLikely", "5\nAlmost\nCertain"],
        fontsize=8.6,
        color="#1E293B",
    )
    ax.set_yticks([1, 2, 3, 4, 5])
    ax.set_yticklabels(
        ["1 Negligible", "2 Minor", "3 Moderate", "4 Major", "5 Catastrophic"],
        fontsize=8.6,
        color="#1E293B",
    )
    ax.set_xlabel("LIKELIHOOD (L)", fontsize=10.2, fontweight="bold", color="#0F172A", labelpad=8)
    ax.set_ylabel("IMPACT (I)", fontsize=10.2, fontweight="bold", color="#0F172A", labelpad=8)
    ax.tick_params(length=0)
    for spine in ax.spines.values():
        spine.set_visible(False)

    ax.set_title(
        "Track A Risk Heat Map (L x I): Initial vs. Residual Risk",
        fontsize=11.6,
        fontweight="bold",
        color="#0F172A",
        pad=12,
    )

    # Right panel: Structured Legend & Risk Reduction Ledger
    ax_leg.set_xlim(0, 10)
    ax_leg.set_ylim(0, 10)
    ax_leg.axis("off")

    ax_leg.text(0.2, 9.55, "Risk Tier Scale (L x I)", fontsize=10.0, fontweight="bold", color="#0F172A")
    tier_defs = [
        ("Low (1 to 5)", "#D8F3DC", "#2D6A4F"),
        ("Medium (6 to 10)", "#FEF3C7", "#B45309"),
        ("High (11 to 15)", "#FED7AA", "#C2410C"),
        ("Critical (16 to 25)", "#FECACA", "#B91C1C"),
    ]
    for idx, (label, bg, border) in enumerate(tier_defs):
        row = idx // 2
        col = idx % 2
        bx = 0.2 + col * 4.9
        by = 8.68 - row * 0.72
        sw = FancyBboxPatch(
            (bx, by),
            0.60,
            0.46,
            boxstyle="round,pad=0.02,rounding_size=0.08",
            facecolor=bg,
            edgecolor=border,
            linewidth=1.3,
        )
        ax_leg.add_patch(sw)
        ax_leg.text(bx + 0.82, by + 0.23, label, va="center", ha="left", fontsize=8.4, color="#1E293B")

    ax_leg.text(0.2, 7.22, "Control Transition Symbols", fontsize=10.0, fontweight="bold", color="#0F172A")
    ax_leg.scatter(0.52, 6.60, s=220, marker="o", facecolor="#1E293B", edgecolor="#FFFFFF", lw=1.2)
    ax_leg.text(0.52, 6.60, "Rk", ha="center", va="center", fontsize=6.8, fontweight="bold", color="#FFFFFF")
    ax_leg.text(1.08, 6.60, "Initial Risk (Before Controls)", va="center", ha="left", fontsize=8.4, color="#1E293B")

    ax_leg.scatter(0.52, 5.95, s=210, marker="s", facecolor="#FFFFFF", edgecolor="#1E293B", lw=1.6)
    ax_leg.text(0.52, 5.95, "Rk'", ha="center", va="center", fontsize=6.6, fontweight="bold", color="#1E293B")
    ax_leg.text(1.08, 5.95, "Residual Risk (After Controls)", va="center", ha="left", fontsize=8.4, color="#1E293B")

    _draw_arrow(ax_leg, (0.22, 5.32), (0.90, 5.32), color="#334155", lw=1.8, mutation_scale=11)
    ax_leg.text(1.08, 5.32, "Risk Reduction via Layered Control Stack", va="center", ha="left", fontsize=8.4, color="#1E293B")

    ax_leg.text(0.2, 4.42, "Audited Risks (Initial -> Residual)", fontsize=10.0, fontweight="bold", color="#0F172A")
    ledger_bg = FancyBboxPatch(
        (0.15, 0.38),
        9.70,
        3.82,
        boxstyle="round,pad=0.05,rounding_size=0.14",
        facecolor="#F8FAFC",
        edgecolor="#CBD5E1",
        linewidth=1.1,
    )
    ax_leg.add_patch(ledger_bg)

    for i, (rid, _, _, _, name, init_s, res_s) in enumerate(risks):
        ry = 3.80 - i * 0.60
        c = line_colors[rid]
        ax_leg.scatter(0.52, ry, s=110, marker="o", facecolor=c, edgecolor="#FFFFFF", lw=0.8, zorder=4)
        ax_leg.text(0.86, ry, f"{rid}: {name}", va="center", ha="left", fontsize=7.9, fontweight="bold", color="#0F172A")
        ax_leg.text(
            9.62,
            ry,
            f"{init_s} -> {res_s}",
            va="center",
            ha="right",
            fontsize=7.3,
            color="#334155",
            family="monospace",
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    plt.subplots_adjust(left=0.07, right=0.98, top=0.92, bottom=0.12)
    fig.savefig(output_path, dpi=300, bbox_inches="tight", facecolor="#FFFFFF")
    plt.close(fig)


def main() -> None:
    arch_path = FIGURES_DIR / "fig_architecture.png"
    heat_path = FIGURES_DIR / "fig_risk_heatmap.png"
    generate_architecture_diagram(arch_path)
    generate_risk_heatmap(heat_path)
    print(f"Generated {arch_path} ({arch_path.stat().st_size:,} bytes)")
    print(f"Generated {heat_path} ({heat_path.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
