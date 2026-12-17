"""Charts and RESULTS.md for the hunt and the model."""


import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402


BLUE, ORANGE, AQUA = "#257de0", "#f47230", "#00b894"
TEXT, MUTED, GRID = "#191919", "#666666", "#e6e6e6"


def _style(ax, title, xlabel=None):
    ax.set_title(title, loc="left", fontsize=12, color=TEXT, pad=12)
    if xlabel:
        ax.set_xlabel(xlabel, color=MUTED)
    ax.tick_params(colors=MUTED, labelsize=9)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color(GRID)
    ax.xaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def chart_brands(bt, path, top=15):
    t = bt.head(top).iloc[::-1]
    fig, ax = plt.subplots(figsize=(8, 5), dpi=150)
    colors = [ORANGE if c else BLUE for c in t["canadian"]]
    ax.barh(t["brand"], t["domains"], color=colors, height=0.7)
    for y, v in enumerate(t["domains"]):
        ax.text(v, y, f" {v:,}", va="center", fontsize=8, color=TEXT)
    _style(ax, "Which couriers do scam sites copy?", "number of different scam domains")
    from matplotlib.patches import Patch
    ax.legend(handles=[Patch(color=BLUE, label="other couriers"), Patch(color=ORANGE,
                                                                        label="Canadian couriers")],
              frameon=False, fontsize=8, loc="lower right")
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def chart_tactics(tt, path):
    t = tt.iloc[::-1]
    fig, ax = plt.subplots(figsize=(8, 3.2), dpi=150)
    ax.barh(t["description"], 100 * t["share_of_hosts"], color=BLUE, height=0.6)
    for y, (v, n) in enumerate(zip(100 * t["share_of_hosts"], t["hosts"])):
        ax.text(v, y, f" {v:.0f}%  ({n:,})", va="center", fontsize=8, color=TEXT)
    ax.set_xlim(0, 100 * t["share_of_hosts"].max() * 1.3)
    _style(ax, "How the fake address is built", "% of courier scam web addresses")
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def chart_words(lt, path):
    t = lt.head(12).iloc[::-1]
    fig, ax = plt.subplots(figsize=(8, 4.4), dpi=150)
    ax.barh(t["word"], 100 * t["scam_share"], color=BLUE, height=0.7)
    for y, (v, x) in enumerate(zip(100 * t["scam_share"], t["times_more_common"])):
        ax.text(v, y, f" {v:.1f}%   ({x:,.0f}x normal sites)", va="center", fontsize=8, color=TEXT)
    ax.set_xlim(0, 100 * t["scam_share"].max() * 1.45)
    _style(ax, "Words scammers put next to the courier name",
           "% of courier scam addresses containing the word")
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def chart_tlds(tl, path):
    t = tl.head(10).iloc[::-1]
    fig, ax = plt.subplots(figsize=(8, 4.2), dpi=150)
    y = range(len(t))
    ax.barh([i + 0.2 for i in y], 100 * t["scam_share"], height=0.38, color=BLUE,
            label="courier scam domains")
    ax.barh([i - 0.2 for i in y], 100 * t["normal_share"], height=0.38, color=ORANGE,
            label="top 1M normal websites")
    ax.set_yticks(list(y), ["." + s for s in t["tld"]])
    _style(ax, "Domain endings: scams vs. normal websites", "% of domains")
    ax.legend(frameon=False, fontsize=8, loc="lower right")
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def chart_model(cv, path):
    names = {"logistic": "Model: logistic regression", "gbm": "Model: gradient boosting"}
    t = cv.copy()
    t["name"] = t["model"].map(lambda m: names.get(m, m.split(" (")[0].capitalize()))
    t = t.iloc[::-1]
    fig, ax = plt.subplots(figsize=(8, 3.6), dpi=150)
    y = range(len(t))
    ax.barh([i + 0.2 for i in y], 100 * t["recall"], height=0.38, color=BLUE, label="scams caught")
    ax.barh([i - 0.2 for i in y], 100 * t["false_alarm_rate"], height=0.38, color=ORANGE,
            label="real look-alike sites wrongly flagged")
    for i, (r, f) in enumerate(zip(100 * t["recall"], 100 * t["false_alarm_rate"])):
        ax.text(r, i + 0.2, f" {r:.0f}%", va="center", fontsize=8, color=TEXT)
        ax.text(f, i - 0.2, f" {f:.0f}%", va="center", fontsize=8, color=TEXT)
    ax.set_yticks(list(y), t["name"])
    ax.set_xlim(0, 112)
    _style(ax, "Telling scam look-alikes from real sites (grouped 5-fold CV)", "%")
    ax.legend(frameon=False, fontsize=8, loc="upper center", bbox_to_anchor=(0.5, -0.22), ncol=2)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def fmt_pct(x, d=1):
    return "n/a" if pd.isna(x) else f"{100 * x:.{d}f}%"
