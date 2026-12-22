"""Génère les visuels officiels du README racine à partir des fichiers de résultats vérifiés.

Sorties :
- `../image.png` : bannière principale (architecture bt-knife FastAPI + React + 7 moteurs Rust + UEBA/RBA/Sigma)
- `../docs/benchmarks_overview.png` : planche 4 graphiques comparatifs (CERT r4.2 vs littérature,
  couplage Sigma+RBA, correction sigma_rs logsource, généralisation multi-datasets)
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
HERO_OUT = ROOT / "image.png"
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


def build_hero() -> None:
    fig = plt.figure(figsize=(16, 9), dpi=150, facecolor=BG)
    ax = fig.add_axes([0, 0, 1, 1], facecolor=BG)
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    # Décor de grille subtil en arrière-plan
    for gx in np.linspace(0.05, 0.95, 19):
        ax.plot([gx, gx], [0.04, 0.96], color="#141C33", lw=0.6, zorder=0)
    for gy in np.linspace(0.08, 0.92, 11):
        ax.plot([0.04, 0.96], [gy, gy], color="#141C33", lw=0.6, zorder=0)

    # Bandeau supérieur d'accentuation
    ax.add_patch(FancyBboxPatch((0.04, 0.935), 0.92, 0.006, boxstyle="round,pad=0,rounding_size=0.003", fc=ACCENT, ec="none", zorder=1))

    # Badge version
    _add_rounded(ax, 0.05, 0.84, 0.245, 0.048, fc="#1E2547", ec=ACCENT, lw=1.2, r=0.012)
    ax.text(0.1725, 0.864, "BLUE TEAM PLATFORM  ·  v1.0.0", color="#A5B4FC", fontsize=10.5,
            fontweight="bold", ha="center", va="center", zorder=3)

    # Badge stack à droite
    _add_rounded(ax, 0.675, 0.84, 0.275, 0.048, fc=SURFACE, ec=BORDER, lw=1.0, r=0.012)
    ax.text(0.8125, 0.864, "FastAPI  ·  React/TS  ·  7 Rust Crates", color=CYAN, fontsize=10.5,
            fontweight="bold", ha="center", va="center", zorder=3)

    # Titre principal
    ax.text(0.05, 0.755, "bt-knife", color=TEXT, fontsize=46, fontweight="bold", ha="left", va="center", zorder=3)
    ax.text(0.285, 0.752, "Threat Intel  +  Sigma  +  UEBA / RBA", color=CYAN, fontsize=25, fontweight="bold", ha="left", va="center", zorder=3)
    ax.text(
        0.05, 0.688,
        "Détection hybride locale : règles Sigma (connues) corroborées avec des profils comportementaux strictement par utilisateur et par machine (inconnues).",
        color=MUTED, fontsize=12.8, ha="left", va="center", zorder=3,
    )

    # 4 cartes KPI avec chiffres EXACTEMENT vérifiés dans les JSON
    kpis = [
        ("3 684", "Règles Sigma actives", "Filtrage logsource strict\n0 fuite inter-OS (dcsync : 0 FP)", ACCENT),
        ("4,34 M", "Événements CERT r4.2", "1 000 users · 541 jours exacts\nlogon, device, file, email, LDAP", CYAN),
        ("0,930", "ROC-AUC (4 sources)", "0,969 sur endpoint seul (Canal A)\nvs 0,841 IsolationForest global", EMERALD),
        ("×8,0", "PR-AUC Sigma + RBA", "0,2836 vs 0,0355 Sigma seul\n93,1 % Ins@10/j · MTTD 0,0 j", AMBER),
    ]
    card_w, gap = 0.212, 0.020
    start_x = 0.05
    for idx, (val, title, sub, col) in enumerate(kpis):
        x = start_x + idx * (card_w + gap)
        _add_rounded(ax, x, 0.43, card_w, 0.20, fc=SURFACE, ec=BORDER, lw=1.3, r=0.016)
        ax.add_patch(FancyBboxPatch((x + 0.012, 0.618), card_w - 0.024, 0.007,
                                    boxstyle="round,pad=0,rounding_size=0.003", fc=col, ec="none", zorder=3))
        ax.text(x + 0.018, 0.565, val, color=col, fontsize=30, fontweight="bold", ha="left", va="center", zorder=3)
        ax.text(x + 0.018, 0.512, title, color=TEXT, fontsize=12.5, fontweight="bold", ha="left", va="center", zorder=3)
        ax.text(x + 0.018, 0.464, sub, color=MUTED, fontsize=9.8, ha="left", va="center", linespacing=1.45, zorder=3)

    # Panneau Architecture en bas
    _add_rounded(ax, 0.05, 0.095, 0.90, 0.275, fc=SURFACE, ec=BORDER, lw=1.2, r=0.016)
    ax.text(0.072, 0.332, "PIPELINE HYBRIDE DE DÉTECTION ET DE CORROBORATION", color="#A5B4FC",
            fontsize=10.5, fontweight="bold", ha="left", va="center", zorder=3)

    # Boîtes du pipeline (espace vertical généreux pour le routage sans croisement)
    boxes = [
        (0.072, 0.130, 0.145, 0.140, "Sources & Logs", "SSH / PAM / Apache\nWindows / Sysmon JSON\nPCAP · IOCs · LANL", "#253156", TEXT),
        (0.258, 0.212, 0.175, 0.078, "sigma_rs (Rust)", "Menaces CONNUES · logsource", "#2B2252", "#C4B5FD"),
        (0.258, 0.115, 0.175, 0.078, "parseur.py + HMAC", "Durées · gabarits · 0 rejet", "#143040", CYAN),
        (0.474, 0.120, 0.195, 0.140, "Modèle par Entité", "1 profil / user · 1 / host\nCanal A (endpoint) + B (email)\nLedoitWolf · LOF · CUSUM", "#13352D", EMERALD),
        (0.710, 0.130, 0.218, 0.140, "RBA & API / Web UI", "corroborated / unknown / known\nPOST /api/v1/analyze/behavioral\nReact 19 · Tailwind v4 · SQLite", "#3A2B12", AMBER),
    ]
    for bx, by, bw, bh, btitle, bsub, bfc, bcol in boxes:
        _add_rounded(ax, bx, by, bw, bh, fc=bfc, ec=bcol, lw=1.3, r=0.012, zorder=3)
        if bh > 0.10:
            ax.text(bx + bw / 2, by + bh * 0.72, btitle, color=bcol, fontsize=11.3, fontweight="bold", ha="center", va="center", zorder=4)
            ax.text(bx + bw / 2, by + bh * 0.34, bsub, color=TEXT, fontsize=9.0, ha="center", va="center", linespacing=1.4, zorder=4)
        else:
            ax.text(bx + bw / 2, by + bh * 0.64, btitle, color=bcol, fontsize=10.8, fontweight="bold", ha="center", va="center", zorder=4)
            ax.text(bx + bw / 2, by + bh * 0.27, bsub, color=TEXT, fontsize=8.6, ha="center", va="center", zorder=4)

    # Flèches directes (parseur + modèle -> RBA)
    direct_arrows = [
        ((0.219, 0.222), (0.256, 0.250), "#C4B5FD"),
        ((0.219, 0.175), (0.256, 0.154), CYAN),
        ((0.435, 0.154), (0.472, 0.175), CYAN),
        ((0.671, 0.190), (0.708, 0.190), EMERALD),
    ]
    for p1, p2, col in direct_arrows:
        arr = FancyArrowPatch(p1, p2, arrowstyle="-|>,head_length=6,head_width=4", color=col, lw=1.8, zorder=5)
        ax.add_patch(arr)

    # Flèche orthogonale au-dessus de "Modèle par Entité" pour sigma_rs -> RBA (0 croisement de texte !)
    path_x = [0.435, 0.453, 0.453, 0.690, 0.690]
    path_y = [0.251, 0.251, 0.296, 0.296, 0.236]
    ax.plot(path_x, path_y, color="#C4B5FD", lw=1.9, solid_joinstyle="round", zorder=5)
    ax.add_patch(FancyArrowPatch((0.690, 0.236), (0.708, 0.236), arrowstyle="-|>,head_length=6,head_width=4", color="#C4B5FD", lw=1.9, zorder=5))
    ax.text(0.5715, 0.305, "hits Sigma (user, host, jour, règle)", color="#C4B5FD", fontsize=8.2, ha="center", va="bottom", fontweight="bold", zorder=5)

    # Pied de page propre
    ax.text(
        0.05, 0.048,
        "Métriques vérifiées sur données réelles isolées (CERT r4.2, SEA, ADFA-LD, OpenStack, AWSCTD, BGL, OTRF, Loghub)  ·  Zéro pickle  ·  CSP stricte & Auth HMAC",
        color=MUTED, fontsize=9.5, ha="left", va="center", zorder=3,
    )
    ax.text(0.95, 0.048, "github.com/Tiemtore-dev/bt-knife", color="#818CF8", fontsize=9.5,
            fontweight="bold", ha="right", va="center", zorder=3)

    fig.savefig(HERO_OUT, dpi=150, facecolor=BG)
    plt.close(fig)
    print(f"Hero saved: {HERO_OUT}")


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

    fig.text(0.05, 0.948, "bt-knife  —  Benchmarks vérifiés & comparaison face à la littérature",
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
    build_hero()
    build_benchmarks_chart()
