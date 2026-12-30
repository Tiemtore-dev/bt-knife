"""Génère les visuels officiels Donzark à partir des fichiers de résultats vérifiés.

Sorties :
- `../docs/assets/hero.png` : bannière principale EN (Donzark + logo loup + pipeline hybride)
- `../docs/assets/hero-fr.png` : bannière principale FR
- `../docs/benchmarks_overview.png` : planche 4 graphiques comparatifs
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
import numpy as np
from PIL import Image

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
HERO_OUT = ROOT / "docs" / "assets" / "hero.png"
HERO_FR_OUT = ROOT / "docs" / "assets" / "hero-fr.png"
LOGO_PATH = ROOT / "docs" / "assets" / "donzark-logo.png"
CHART_OUT = ROOT / "docs" / "benchmarks_overview.png"

# Palette sombre SOC / moderne (contraste élevé, daltonien-friendly)
BG = "#0B1020"
SURFACE = "#131A2E"
SURFACE_ALT = "#19223B"
BORDER = "#283558"
TEXT = "#F1F5F9"
MUTED = "#94A3B8"
ACCENT = "#6366F1"      # indigo
CYAN = "#22D3EE"        # cyan
EMERALD = "#34D399"     # vert émeraude
AMBER = "#FBBF24"       # ambre
ROSE = "#FB7185"        # corail/rouge doux
SLATE_BAR = "#475569"


def _add_rounded(ax, x, y, w, h, fc=SURFACE, ec=BORDER, lw=1.2, r=0.02, zorder=2):
    patch = FancyBboxPatch(
        (x, y), w, h,
        boxstyle=f"round,pad=0.004,rounding_size={r}",
        facecolor=fc, edgecolor=ec, linewidth=lw, zorder=zorder,
    )
    ax.add_patch(patch)
    return patch


def build_hero(lang: str = "en") -> None:
    """Bannière éditoriale Donzark : bleu nuit profond du logo + blanc net + accent rouge œil (#EF4444)
    et touche sarcelle (#14B8A6) du caméléon UEBA.
    """
    bg = "#0A111F"
    surface = "#111A2E"
    border = "#24324E"
    text_hi = "#F4F7FC"
    text_mid = "#CBD5E1"
    text_dim = "#8A99B5"
    accent = "#EF4444"
    teal = "#2DD4BF"
    is_fr = lang == "fr"
    out_path = HERO_FR_OUT if is_fr else HERO_OUT

    fig = plt.figure(figsize=(16, 7.6), dpi=160, facecolor=bg)
    ax = fig.add_axes([0, 0, 1, 1], facecolor=bg)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    # Fine barre d'accentuation supérieure (crimson Donzark + subtle teal segment)
    ax.plot([0.055, 0.945], [0.915, 0.915], color=border, lw=1.0, zorder=1)
    ax.plot([0.055, 0.140], [0.915, 0.915], color=accent, lw=2.6, solid_capstyle="round", zorder=2)
    ax.plot([0.146, 0.185], [0.915, 0.915], color=teal, lw=2.6, solid_capstyle="round", zorder=2)

    # Métadonnées sobrement alignées
    ax.text(0.055, 0.858, "DONZARK  ·  V2.0.0  ·  BLUE TEAM SOC PLATFORM  (EX BT-KNIFE)", color=text_dim,
            fontsize=9.3, fontweight="bold", ha="left", va="center", zorder=3)
    ax.text(0.945, 0.858, "FastAPI  ·  React / TypeScript  ·  7 Rust Engines", color=text_dim,
            fontsize=9.3, ha="right", va="center", zorder=3)

    # Logo Donzark (loup dans losange transparent) à gauche du titre
    has_logo = LOGO_PATH.is_file()
    if has_logo:
        logo_im = Image.open(LOGO_PATH).convert("RGBA")
        # Axes carrés en coordonnées figure (16 x 7.6 ratio)
        logo_h = 0.225
        logo_w = logo_h * (7.6 / 16.0)
        ax_logo = fig.add_axes([0.050, 0.618, logo_w, logo_h], facecolor="none", zorder=5)
        ax_logo.imshow(logo_im)
        ax_logo.axis("off")
        tx_title = 0.172
    else:
        tx_title = 0.055

    # Titre principal clair et explicite
    ax.text(tx_title, 0.768, "Donzark", color=text_hi, fontsize=46, fontweight="bold",
            ha="left", va="center", zorder=3)
    headline = (
        "Corrélation hybride Sigma + UEBA / RBA"
        if is_fr
        else "Hybrid Sigma + UEBA / RBA Threat Platform"
    )
    subtitle = (
        "Plateforme locale d'investigation SOC et de détection d'anomalies : Threat Intel (12 sources), YARA, Snort/Suricata,\n"
        "règles Sigma structurées pour les menaces connues et profils comportementaux par entité pour les menaces camouflées."
        if is_fr
        else "Local-first SOC investigation and detection platform: 12 Threat Intel sources, YARA, Snort/Suricata IDS,\n"
        "structured Sigma rules for known threats, and per-entity behavioral profiles exposing camouflaged drift."
    )
    ax.text(tx_title, 0.692, headline, color=accent,
            fontsize=17.5, fontweight="bold", ha="left", va="center", zorder=3)
    ax.text(
        tx_title, 0.625, subtitle,
        color=text_mid, fontsize=11.0, ha="left", va="center", linespacing=1.5, zorder=3,
    )

    # Bandeau sobre de 4 indicateurs séparés par de fins filets verticaux
    ax.plot([0.055, 0.945], [0.558, 0.558], color=border, lw=1.0, zorder=1)
    ax.plot([0.055, 0.945], [0.378, 0.378], color=border, lw=1.0, zorder=1)
    if is_fr:
        kpis = [
            ("3 684", "Règles Sigma actives", "Filtrage logsource strict · 0 fuite inter-OS"),
            ("4,34 M", "Événements CERT r4.2", "1 000 utilisateurs · 541 jours exacts"),
            ("0,930", "ROC-AUC (4 sources)", "0,969 endpoint seul · 0,841 global IF"),
            ("×8,0", "PR-AUC Sigma + RBA", "Régime R2 mixte · 0,2836 vs 0,0355 · Ins@10 93,1 %"),
        ]
        arch_label = "ARCHITECTURE DE DÉTECTION"
        stages = [
            (0.055, 0.145, 0.185, 0.142, "01  ·  Ingestion", "Logs SSH / PAM / Apache\nWindows & Sysmon JSON\nPCAP · IOCs · LANL"),
            (0.285, 0.145, 0.195, 0.142, "02  ·  Menaces connues", "sigma_rs (Rust)\nlogsource + champs JSON\nsnort_rs · yara_rs · TI (12)"),
            (0.525, 0.145, 0.195, 0.142, "03  ·  UEBA par entité", "1 modèle / user · 1 / host\nCanal A endpoint · B email\nLedoitWolf · LOF · CUSUM"),
            (0.765, 0.145, 0.180, 0.142, "04  ·  Corroboration RBA", "Score cumulatif décroissant\ncorroborated / unknown\nAPI FastAPI + Web UI"),
        ]
        footer = "Évalué sur jeux réels isolés : CERT r4.2 · SEA · ADFA-LD · OpenStack · AWSCTD · BGL · OTRF · Loghub"
    else:
        kpis = [
            ("3,684", "Active Sigma rules", "Strict logsource filter · 0 cross-OS leaks"),
            ("4.34M", "CERT r4.2 events", "1,000 users · 541 exact label days"),
            ("0.930", "ROC-AUC (4 sources)", "0.969 endpoint only · 0.841 global IF"),
            ("×8.0", "PR-AUC Sigma + RBA", "Mixed R2 regime · 0.2836 vs 0.0355 · Ins@10 93.1%"),
        ]
        arch_label = "DETECTION PIPELINE"
        stages = [
            (0.055, 0.145, 0.185, 0.142, "01  ·  Ingestion", "SSH / PAM / Apache logs\nWindows & Sysmon JSON\nPCAP · IOCs · LANL"),
            (0.285, 0.145, 0.195, 0.142, "02  ·  Known threats", "sigma_rs (Rust)\nlogsource + JSON fields\nsnort_rs · yara_rs · 12 TI"),
            (0.525, 0.145, 0.195, 0.142, "03  ·  Per-entity UEBA", "1 model / user · 1 / host\nChannel A endpoint · B email\nLedoitWolf · LOF · CUSUM"),
            (0.765, 0.145, 0.180, 0.142, "04  ·  RBA corroboration", "Decaying cumulative risk\ncorroborated / unknown\nFastAPI + React Web UI"),
        ]
        footer = "Evaluated on strictly isolated real datasets: CERT r4.2 · SEA · ADFA-LD · OpenStack · AWSCTD · BGL · OTRF · Loghub"
    col_w = (0.945 - 0.055) / 4.0
    for i, (val, label, detail) in enumerate(kpis):
        x0 = 0.055 + i * col_w
        if i > 0:
            ax.plot([x0, x0], [0.402, 0.534], color=border, lw=0.9, zorder=1)
        tx = x0 + (0.0 if i == 0 else 0.022)
        val_color = text_hi if i < 3 else teal
        ax.text(tx, 0.498, val, color=val_color, fontsize=27,
                fontweight="bold", ha="left", va="center", zorder=3)
        ax.text(tx, 0.443, label, color=text_mid, fontsize=10.8, fontweight="bold",
                ha="left", va="center", zorder=3)
        ax.text(tx, 0.405, detail, color=text_dim, fontsize=8.4, ha="left", va="center", zorder=3)

    # Architecture explicite en 4 étapes sobres et lisibles
    ax.text(0.055, 0.330, arch_label, color=text_dim,
            fontsize=9.2, fontweight="bold", ha="left", va="center", zorder=3)

    for idx, (bx, by, bw, bh, title, body) in enumerate(stages):
        _add_rounded(ax, bx, by, bw, bh, fc=surface, ec=border, lw=1.1, r=0.010, zorder=2)
        if idx == 2:
            ax.add_patch(FancyBboxPatch((bx, by + bh - 0.008), bw, 0.008,
                                        boxstyle="round,pad=0,rounding_size=0.004", fc=teal, ec="none", zorder=3))
        if idx == 3:
            ax.add_patch(FancyBboxPatch((bx, by + bh - 0.008), bw, 0.008,
                                        boxstyle="round,pad=0,rounding_size=0.004", fc=accent, ec="none", zorder=3))
        title_col = teal if idx == 2 else (accent if idx == 3 else text_hi)
        ax.text(bx + 0.015, by + bh - 0.032, title, color=title_col,
                fontsize=10.0, fontweight="bold", ha="left", va="center", zorder=3)
        ax.text(bx + 0.015, by + 0.052, body, color=text_dim, fontsize=8.8,
                ha="left", va="center", linespacing=1.48, zorder=3)

    # Flèches sobres entre les 4 étapes
    for x1, x2 in ((0.242, 0.282), (0.482, 0.522), (0.722, 0.762)):
        ax.add_patch(FancyArrowPatch((x1, 0.216), (x2, 0.216),
                                     arrowstyle="-|>,head_length=5,head_width=3.5",
                                     color=text_dim, lw=1.3, zorder=4))

    # Pied de page minimaliste
    ax.plot([0.055, 0.945], [0.090, 0.090], color=border, lw=0.9, zorder=1)
    ax.text(0.055, 0.052, footer,
            color=text_dim, fontsize=8.9, ha="left", va="center", zorder=3)
    ax.text(0.945, 0.052, "github.com/Tiemtore-dev/bt-knife",
            color=text_hi, fontsize=9.0, fontweight="bold", ha="right", va="center", zorder=3)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=160, facecolor=bg)
    plt.close(fig)
    print(f"Hero ({lang}) saved: {out_path}")


def build_benchmarks_chart() -> None:
    r_rba = json.loads((HERE / "results_cert_r42_rba.json").read_text(encoding="utf-8"))
    r_sig = json.loads((HERE / "results_sigma_coupling.json").read_text(encoding="utf-8"))
    r_ext = json.loads((HERE / "results_extra_datasets.json").read_text(encoding="utf-8"))
    r_bn = json.loads((HERE / "results_benchmark.json").read_text(encoding="utf-8"))

    plt.rcParams.update({
        "text.color": TEXT,
        "axes.labelcolor": MUTED,
        "xtick.color": MUTED,
        "ytick.color": TEXT,
        "axes.edgecolor": BORDER,
        "figure.facecolor": BG,
        "axes.facecolor": SURFACE,
        "font.size": 10,
    })

    fig, axes = plt.subplots(2, 2, figsize=(16.5, 10.8), dpi=150)
    fig.patch.set_facecolor(BG)
    fig.subplots_adjust(left=0.135, right=0.955, top=0.875, bottom=0.10, wspace=0.30, hspace=0.40)

    fig.text(0.05, 0.948, "Donzark  —  Benchmarks vérifiés & comparaison face à la littérature",
             color=TEXT, fontsize=20, fontweight="bold")
    fig.text(0.05, 0.916, "Données réelles strictement isolées  ·  Aucun mélange de datasets  ·  Modèles non supervisés uniquement",
             color=MUTED, fontsize=11.5)

    # ── Panel A : CERT r4.2 ROC-AUC vs littérature non supervisée ──────────────
    ax = axes[0, 0]
    labels_a = [
        "Hasard (témoin)",
        "Global IForest\n(sans identité)",
        "Litt. OCSVM / HMM\n(milieu 0,83–0,89)",
        "Litt. AE + IF\n(milieu 0,89–0,90)",
        "Notre Multi-canal\nMAX(A,B) — 4 src",
        "Litt. Transformer\n(UBS, arXiv 2025/26)",
        "Litt. GNN+BiLSTM\n(milieu 0,95–0,98)",
        "Notre Canal A\n(endpoint pur)",
    ]
    vals_a = [
        r_rba["metrics"]["hasard (témoin)"]["roc_auc"],
        r_rba["metrics"]["IsolationForest GLOBAL"]["roc_auc"],
        0.860,
        0.895,
        0.930,
        0.950,
        0.965,
        0.969,
    ]
    cols_a = [SLATE_BAR, ROSE, "#3B4A6B", "#3B4A6B", CYAN, "#3B4A6B", "#3B4A6B", EMERALD]
    hatches_a = ["", "", "//", "//", "", "//", "//", ""]
    y_pos = np.arange(len(labels_a))
    bars = ax.barh(y_pos, vals_a, color=cols_a, edgecolor=BORDER, height=0.64)
    for b, h in zip(bars, hatches_a):
        b.set_hatch(h)
    # Barres d'intervalle pour plages littérature
    err_map = {2: 0.03, 3: 0.008, 6: 0.015}
    ax.errorbar([0.860, 0.895, 0.965], [2, 3, 6], xerr=[[0.03, 0.008, 0.015], [0.03, 0.008, 0.015]],
                fmt="none", ecolor=MUTED, elinewidth=1.4, capsize=3)
    for idx_y, (y, v) in enumerate(zip(y_pos, vals_a)):
        pad = err_map.get(idx_y, 0.0) + 0.009
        ax.text(v + pad, y, f"{v:.3f}", va="center", ha="left", fontsize=9.2, color=TEXT, fontweight="bold")
    ax.set_yticks(y_pos)
    ax.set_yticklabels(labels_a, fontsize=8.8)
    ax.set_xlim(0.45, 1.05)
    ax.set_title("A. CERT r4.2 — ROC-AUC vs littérature (non supervisé)", color=TEXT, fontsize=12, fontweight="bold", pad=10, loc="left")
    ax.grid(axis="x", color="#222D4A", lw=0.7, linestyle="--")
    ax.set_axisbelow(True)
    ax.text(0.0, -0.155, "Hachuré = littérature publiée (avec http.csv)  ·  Plein = mesuré ici (sans http.csv)",
            transform=ax.transAxes, color=MUTED, fontsize=8.0, ha="left", va="top")

    # ── Panel B : Couplage Sigma + RBA (Régime R2 SOC mixte) ─────────────────
    ax = axes[0, 1]
    reg2 = r_sig["experiment_b_cert_coupling"]["R2_soc_mixte_40pct_sigma_1pct_fp"]
    sys_names = ["Sigma\nseul", "Comportement\nseul (RBA)", "Couplé\nSigma + RBA"]
    sys_keys = ["Sigma seul", "Comportement seul (RBA)", "Couplé Sigma+Comportement"]
    pr_aucs = [reg2[k]["pr_auc"] for k in sys_keys]
    ins10 = [reg2[k]["ins_rec@10/j"] for k in sys_keys]
    x = np.arange(len(sys_names))
    w = 0.34
    b1 = ax.bar(x - w / 2, pr_aucs, width=w, color=ACCENT, label="PR-AUC (rareté 0,22 %)")
    b2 = ax.bar(x + w / 2, [v * 0.32 for v in ins10], width=w, color=EMERALD, alpha=0.0)  # placeholder
    b2.remove()
    ax2 = ax.twinx()
    ax2.spines["right"].set_color(BORDER)
    ax2.tick_params(axis="y", colors=EMERALD)
    b2 = ax2.bar(x + w / 2, [v * 100 for v in ins10], width=w, color=EMERALD, label="Insider Recall @10/j (%)")
    for rect, v in zip(b1, pr_aucs):
        ax.text(rect.get_x() + rect.get_width() / 2, v + 0.008, f"{v:.4f}", ha="center", va="bottom", fontsize=9, fontweight="bold", color="#C4B5FD")
    for rect, v in zip(b2, ins10):
        ax2.text(rect.get_x() + rect.get_width() / 2, v * 100 + 2.0, f"{v*100:.1f}%", ha="center", va="bottom", fontsize=9, fontweight="bold", color=EMERALD)
    ax.set_xticks(x)
    ax.set_xticklabels(sys_names, fontsize=9.8)
    ax.set_ylim(0, 0.36)
    ax2.set_ylim(0, 112)
    ax.set_ylabel("PR-AUC", color="#C4B5FD", fontsize=9.5)
    ax2.set_ylabel("Ins@10/j (%)", color=EMERALD, fontsize=9.5)
    ax.set_title("B. Couplage Sigma + RBA (CERT r4.2, régime R2 mixte)", color=TEXT, fontsize=12, fontweight="bold", pad=10, loc="left")
    ax.grid(axis="y", color="#222D4A", lw=0.7, linestyle="--")
    ax.set_axisbelow(True)
    ax.annotate("×8,0 vs Sigma\n×2,5 vs RBA", xy=(2 - w / 2, 0.2836), xytext=(1.05, 0.305),
                color=AMBER, fontsize=8.8, fontweight="bold",
                arrowprops=dict(arrowstyle="->", color=AMBER, lw=1.2))
    h1, l1 = ax.get_legend_handles_labels()
    h2, l2 = ax2.get_legend_handles_labels()
    ax.legend(h1 + h2, l1 + l2, loc="upper left", frameon=True, facecolor=SURFACE_ALT, edgecolor=BORDER, fontsize=8.2)

    # ── Panel C : Correction bug logsource sigma_rs (log scale) ──────────────
    ax = axes[1, 0]
    traces = ["mimikatz\n(6 026 evs)", "ntdsutil\n(11 184 evs)", "dcsync\n(869 evs)"]
    before_per_1k = [26540, 17030, 27530]
    after_per_1k = [6.0, 22.8, 0.3]  # 0.0 représenté à 0.3 en échelle log + étiquette "0 FP"
    xc = np.arange(len(traces))
    wc = 0.35
    bc1 = ax.bar(xc - wc / 2, before_per_1k, width=wc, color=ROSE, label="Avant (sans logsource)")
    bc2 = ax.bar(xc + wc / 2, after_per_1k, width=wc, color=EMERALD, label="Après (logsource + JSON)")
    ax.set_yscale("log")
    ax.set_ylim(0.15, 360000)
    for rect, v in zip(bc1, before_per_1k):
        ax.text(rect.get_x() + rect.get_width() / 2, v * 1.25, f"{v:,.0f}".replace(",", " "),
                ha="center", va="bottom", fontsize=8.5, color=ROSE, fontweight="bold")
    for rect, lbl in zip(bc2, ["6,0", "22,8", "0 FP"]):
        h = rect.get_height()
        ax.text(rect.get_x() + rect.get_width() / 2, max(h * 1.45, 0.55), lbl,
                ha="center", va="bottom", fontsize=8.8, color=EMERALD, fontweight="bold")
    ax.set_xticks(xc)
    ax.set_xticklabels(traces, fontsize=9.8)
    ax.set_ylabel("Hits / 1 000 événements (log)", color=MUTED, fontsize=9.5)
    ax.set_title("C. Correction sigma_rs (OTRF Windows/Sysmon)", color=TEXT, fontsize=12, fontweight="bold", pad=10, loc="left")
    ax.grid(axis="y", color="#222D4A", lw=0.7, linestyle="--")
    ax.set_axisbelow(True)
    ax.legend(loc="upper center", ncol=2, frameon=True, facecolor=SURFACE_ALT, edgecolor=BORDER, fontsize=8.3)

    # ── Panel D : Généralisation multi-datasets (100 % isolés) ───────────────
    ax = axes[1, 1]
    ds_names = ["OpenStack", "AWSCTD", "SEA", "CERT r4.2", "BGL", "ADFA-LD", "Hadoop*"]
    rand_v = [
        r_ext["OpenStack"]["metrics"]["hasard (témoin)"]["roc_auc"],
        r_ext["AWSCTD"]["metrics"]["hasard (témoin)"]["roc_auc"],
        r_bn["sea"]["metrics"]["hasard"]["roc_auc"],
        r_rba["metrics"]["hasard (témoin)"]["roc_auc"],
        r_ext["BGL"]["metrics"]["hasard (témoin)"]["roc_auc"],
        r_bn["adfa"]["metrics"]["hasard"]["roc_auc"],
        r_ext["Hadoop"]["metrics"]["hasard (témoin)"]["roc_auc"],
    ]
    if_v = [
        r_ext["OpenStack"]["metrics"]["IsolationForest"]["roc_auc"],
        r_ext["AWSCTD"]["metrics"]["IsolationForest"]["roc_auc"],
        r_bn["sea"]["metrics"]["IsolationForest par user"]["roc_auc"],
        r_rba["metrics"]["IsolationForest GLOBAL"]["roc_auc"],
        r_ext["BGL"]["metrics"]["IsolationForest"]["roc_auc"],
        r_bn["adfa"]["metrics"]["IsolationForest"]["roc_auc"],
        r_ext["Hadoop"]["metrics"]["IsolationForest"]["roc_auc"],
    ]
    ours_v = [
        r_ext["OpenStack"]["metrics"]["HYBRIDE log1p (Markov+Maha+LOF)"]["roc_auc"],
        r_ext["AWSCTD"]["metrics"]["Mahalanobis (LedoitWolf)"]["roc_auc"],
        r_bn["sea"]["metrics"]["hybride (Q-Uni + NB + IF)"]["roc_auc"],
        0.930,
        r_ext["BGL"]["metrics"]["Mahalanobis (LedoitWolf)"]["roc_auc"],
        r_bn["adfa"]["metrics"]["bigrammes Markov"]["roc_auc"],
        r_ext["Hadoop"]["metrics"]["Mahalanobis (LedoitWolf)"]["roc_auc"],
    ]
    xd = np.arange(len(ds_names))
    wd = 0.26
    ax.bar(xd - wd, rand_v, width=wd, color=SLATE_BAR, label="Hasard (témoin)")
    ax.bar(xd, if_v, width=wd, color=AMBER, label="IsolationForest")
    bo = ax.bar(xd + wd, ours_v, width=wd, color=CYAN, label="Meilleur modèle proposé")
    for rect, v in zip(bo, ours_v):
        ax.text(rect.get_x() + rect.get_width() / 2, v + 0.015, f"{v:.2f}", ha="center", va="bottom",
                fontsize=8.0, color=CYAN, fontweight="bold")
    ax.set_xticks(xd)
    ax.set_xticklabels(ds_names, fontsize=9.0, rotation=12)
    ax.set_ylim(0.35, 1.12)
    ax.set_ylabel("ROC-AUC", color=MUTED, fontsize=9.5)
    ax.set_title("D. Généralisation multi-datasets (100 % isolés)", color=TEXT, fontsize=12, fontweight="bold", pad=10, loc="left")
    ax.grid(axis="y", color="#222D4A", lw=0.7, linestyle="--")
    ax.set_axisbelow(True)
    ax.legend(loc="upper right", frameon=True, facecolor=SURFACE_ALT, edgecolor=BORDER, fontsize=8.0)
    ax.text(0.0, -0.20, "*Hadoop : seulement 17 séquences d'entraînement (démarrage à froid extrême)",
            transform=ax.transAxes, color=MUTED, fontsize=8.0, ha="left", va="top")

    CHART_OUT.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(CHART_OUT, dpi=150, facecolor=BG)
    plt.close(fig)
    print(f"Chart saved: {CHART_OUT}")


if __name__ == "__main__":
    build_hero("en")
    build_hero("fr")
    build_benchmarks_chart()
