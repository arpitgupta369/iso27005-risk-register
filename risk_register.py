#!/usr/bin/env python3
"""
ISO 27005 Risk Register
======================

An information security risk register aligned to the ISO/IEC 27005 approach:

    * a 5x5 likelihood x impact matrix
    * inherent risk vs residual risk (risk after treatment)
    * treatment options: mitigate / accept / transfer / avoid
    * owner and status tracking
    * a risk heat-map (matplotlib PNG if available, else an ASCII grid)
    * a Markdown report
    * CSV import / export

Usage:
    python risk_register.py --demo                 # seed ~8 risks + heat map + report
    python risk_register.py add ...                # add a risk (see --help)
    python risk_register.py list                   # list risks
    python risk_register.py heatmap                # render inherent + residual heat maps
    python risk_register.py report                 # write risk_report.md
    python risk_register.py export --out risks.csv
    python risk_register.py import --in risks.csv
"""

import argparse
import csv
import json
import os
import sys
from datetime import date

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RISKS_FILE = os.path.join(BASE_DIR, "risks.json")
REPORT_FILE = os.path.join(BASE_DIR, "risk_report.md")
HEATMAP_INHERENT = os.path.join(BASE_DIR, "heatmap_inherent.png")
HEATMAP_RESIDUAL = os.path.join(BASE_DIR, "heatmap_residual.png")

TREATMENTS = ("mitigate", "accept", "transfer", "avoid")
STATUSES = ("open", "treated", "accepted", "closed")

LIKELIHOOD_LABELS = {1: "Rare", 2: "Unlikely", 3: "Possible", 4: "Likely", 5: "Almost certain"}
IMPACT_LABELS = {1: "Negligible", 2: "Minor", 3: "Moderate", 4: "Major", 5: "Severe"}


# --------------------------------------------------------------------------- #
# Model
# --------------------------------------------------------------------------- #
def level_for(score):
    if score >= 20:
        return "Critical"
    if score >= 12:
        return "High"
    if score >= 6:
        return "Medium"
    return "Low"


def load_risks():
    if os.path.exists(RISKS_FILE):
        with open(RISKS_FILE, "r", encoding="utf-8") as fh:
            return json.load(fh)
    return []


def save_risks(risks):
    with open(RISKS_FILE, "w", encoding="utf-8") as fh:
        json.dump(risks, fh, indent=2)


def _next_id(risks):
    return f"R-{len(risks) + 1:03d}"


def make_risk(asset, threat, vuln, i_like, i_imp, treatment,
              r_like, r_imp, owner="", status="open", notes="", rid=None):
    for v, name in ((i_like, "inherent likelihood"), (i_imp, "inherent impact"),
                    (r_like, "residual likelihood"), (r_imp, "residual impact")):
        if not (1 <= int(v) <= 5):
            raise ValueError(f"{name} must be 1-5")
    if treatment not in TREATMENTS:
        raise ValueError(f"treatment must be one of {TREATMENTS}")
    if status not in STATUSES:
        raise ValueError(f"status must be one of {STATUSES}")
    i_score = int(i_like) * int(i_imp)
    r_score = int(r_like) * int(r_imp)
    return {
        "id": rid,
        "asset": asset, "threat": threat, "vulnerability": vuln,
        "inherent_likelihood": int(i_like), "inherent_impact": int(i_imp),
        "inherent_score": i_score, "inherent_level": level_for(i_score),
        "treatment": treatment,
        "residual_likelihood": int(r_like), "residual_impact": int(r_imp),
        "residual_score": r_score, "residual_level": level_for(r_score),
        "owner": owner, "status": status, "notes": notes,
        "updated": date.today().isoformat(),
    }


def add_risk(**kwargs):
    risks = load_risks()
    risk = make_risk(**kwargs)
    risk["id"] = _next_id(risks)
    risks.append(risk)
    save_risks(risks)
    return risk


# --------------------------------------------------------------------------- #
# Heat map
# --------------------------------------------------------------------------- #
def _grid_counts(risks, like_key, imp_key):
    # grid[impact][likelihood] -> list of risk ids ; impact 5..1 rows, likelihood 1..5 cols
    grid = {imp: {lik: [] for lik in range(1, 6)} for imp in range(1, 6)}
    for r in risks:
        grid[r[imp_key]][r[like_key]].append(r["id"])
    return grid


def ascii_heatmap(risks, which="inherent"):
    like_key = f"{which}_likelihood"
    imp_key = f"{which}_impact"
    grid = _grid_counts(risks, like_key, imp_key)
    lines = []
    lines.append(f"\n  {which.capitalize()} risk heat-map (count per cell)")
    lines.append("  Impact\\Likelihood ->")
    header = "        " + "".join(f"  L{l}  " for l in range(1, 6))
    lines.append(header)
    for imp in range(5, 0, -1):
        cells = []
        for lik in range(1, 6):
            score = imp * lik
            tag = level_for(score)[0]  # C/H/M/L
            n = len(grid[imp][lik])
            cells.append(f" {tag}{n:>2} ")
        lines.append(f"  I{imp} |" + "".join(cells))
    lines.append("  Legend: cell = <level-initial><count>; "
                 "L=Low M=Medium H=High C=Critical")
    return "\n".join(lines)


def matplotlib_heatmap(risks, which, out_path):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        import numpy as np
    except Exception:
        return None

    like_key = f"{which}_likelihood"
    imp_key = f"{which}_impact"
    grid = _grid_counts(risks, like_key, imp_key)

    # Score background (impact rows 5..1 top-to-bottom, likelihood cols 1..5).
    scores = np.array([[imp * lik for lik in range(1, 6)]
                       for imp in range(5, 0, -1)])
    counts = np.array([[len(grid[imp][lik]) for lik in range(1, 6)]
                       for imp in range(5, 0, -1)])

    from matplotlib.colors import ListedColormap, BoundaryNorm
    cmap = ListedColormap(["#22c55e", "#eab308", "#f97316", "#ef4444"])
    norm = BoundaryNorm([1, 6, 12, 20, 26], cmap.N)

    fig, ax = plt.subplots(figsize=(6.5, 6))
    ax.imshow(scores, cmap=cmap, norm=norm, aspect="equal")
    ax.set_xticks(range(5)); ax.set_xticklabels(range(1, 6))
    ax.set_yticks(range(5)); ax.set_yticklabels(range(5, 0, -1))
    ax.set_xlabel("Likelihood"); ax.set_ylabel("Impact")
    ax.set_title(f"{which.capitalize()} Risk Heat-Map")
    for r in range(5):
        for c in range(5):
            n = counts[r][c]
            txt = f"{scores[r][c]}" + (f"\n({n})" if n else "")
            ax.text(c, r, txt, ha="center", va="center", fontsize=9,
                    color="#111", fontweight="bold" if n else "normal")
    fig.tight_layout()
    fig.savefig(out_path, dpi=120)
    plt.close(fig)
    return out_path


def render_heatmaps(risks):
    notes = []
    for which, out in (("inherent", HEATMAP_INHERENT), ("residual", HEATMAP_RESIDUAL)):
        path = matplotlib_heatmap(risks, which, out)
        if path:
            notes.append(f"  {which}: {os.path.basename(path)}")
        else:
            print(ascii_heatmap(risks, which))
    if notes:
        print("\nHeat-maps written (matplotlib):")
        print("\n".join(notes))
    else:
        print("\n(matplotlib not installed - ASCII heat-maps shown above)")


# --------------------------------------------------------------------------- #
# Report / CSV
# --------------------------------------------------------------------------- #
CSV_FIELDS = ["id", "asset", "threat", "vulnerability",
              "inherent_likelihood", "inherent_impact", "inherent_score", "inherent_level",
              "treatment",
              "residual_likelihood", "residual_impact", "residual_score", "residual_level",
              "owner", "status", "notes", "updated"]


def export_csv(out_path):
    risks = load_risks()
    with open(out_path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for r in risks:
            writer.writerow({k: r.get(k, "") for k in CSV_FIELDS})
    return len(risks)


def import_csv(in_path):
    imported = []
    with open(in_path, "r", encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            risk = make_risk(
                row["asset"], row["threat"], row["vulnerability"],
                row["inherent_likelihood"], row["inherent_impact"], row["treatment"],
                row["residual_likelihood"], row["residual_impact"],
                owner=row.get("owner", ""), status=row.get("status", "open"),
                notes=row.get("notes", ""), rid=row.get("id") or None)
            imported.append(risk)
    for i, r in enumerate(imported, 1):
        if not r["id"]:
            r["id"] = f"R-{i:03d}"
    save_risks(imported)
    return len(imported)


def write_report():
    risks = load_risks()
    lines = []
    lines.append("# ISO 27005 Information Security Risk Register\n")
    lines.append(f"_Generated {date.today().isoformat()} - {len(risks)} risks_\n")

    counts = {lvl: 0 for lvl in ("Critical", "High", "Medium", "Low")}
    for r in risks:
        counts[r["residual_level"]] += 1
    lines.append("## Residual risk summary\n")
    lines.append("| Level | Count |")
    lines.append("|-------|-------|")
    for lvl in ("Critical", "High", "Medium", "Low"):
        lines.append(f"| {lvl} | {counts[lvl]} |")
    lines.append("")

    lines.append("## Risk register\n")
    lines.append("| ID | Asset | Threat | Inherent (LxI=S) | Treatment | Residual (LxI=S) | Owner | Status |")
    lines.append("|----|-------|--------|------------------|-----------|------------------|-------|--------|")
    for r in sorted(risks, key=lambda x: x["residual_score"], reverse=True):
        inh = f"{r['inherent_likelihood']}x{r['inherent_impact']}={r['inherent_score']} ({r['inherent_level']})"
        res = f"{r['residual_likelihood']}x{r['residual_impact']}={r['residual_score']} ({r['residual_level']})"
        lines.append(f"| {r['id']} | {r['asset']} | {r['threat']} | {inh} | "
                     f"{r['treatment']} | {res} | {r['owner']} | {r['status']} |")
    lines.append("")
    lines.append("## Risk detail\n")
    for r in sorted(risks, key=lambda x: x["residual_score"], reverse=True):
        lines.append(f"### {r['id']} - {r['asset']}")
        lines.append(f"- **Threat / vulnerability:** {r['threat']} exploiting {r['vulnerability']}")
        lines.append(f"- **Inherent risk:** {r['inherent_score']} ({r['inherent_level']})")
        lines.append(f"- **Treatment:** {r['treatment']}")
        lines.append(f"- **Residual risk:** {r['residual_score']} ({r['residual_level']})")
        lines.append(f"- **Owner:** {r['owner'] or 'unassigned'} | **Status:** {r['status']}")
        if r["notes"]:
            lines.append(f"- **Notes:** {r['notes']}")
        lines.append("")

    with open(REPORT_FILE, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return REPORT_FILE


def print_summary():
    risks = load_risks()
    print("\n=== ISO 27005 Risk Register ===")
    print(f" Risks: {len(risks)}")
    for phase in ("inherent", "residual"):
        counts = {lvl: 0 for lvl in ("Critical", "High", "Medium", "Low")}
        for r in risks:
            counts[r[f"{phase}_level"]] += 1
        print(f" {phase.capitalize():<9}: " +
              "  ".join(f"{k} {v}" for k, v in counts.items()))


# --------------------------------------------------------------------------- #
# Demo
# --------------------------------------------------------------------------- #
DEMO_RISKS = [
    ("Citizen health MIS database", "SQL injection", "Unparameterised legacy queries",
     4, 5, "mitigate", 2, 5, "Data Engineering", "open",
     "WAF deployed; parameterised rewrite in progress."),
    ("ETL pipeline secrets", "Credential theft", "Secrets stored in config files",
     4, 5, "mitigate", 2, 4, "Platform", "treated", "Moved to a vault."),
    ("Public dashboard", "DDoS", "No rate limiting at edge",
     3, 3, "transfer", 2, 3, "Ops", "treated", "CDN absorbs volumetric attacks."),
    ("Backup archive", "Ransomware", "No offline/immutable copy",
     3, 5, "mitigate", 2, 4, "Ops", "open", "Immutable backup tier planned."),
    ("Vendor SFTP integration", "Data interception", "Plaintext FTP still enabled",
     3, 4, "mitigate", 1, 4, "Integration", "treated", "Enforced SFTP/TLS."),
    ("Employee laptops", "Malware / data loss", "No full-disk encryption",
     3, 4, "mitigate", 2, 3, "IT", "open", "BitLocker rollout underway."),
    ("Legacy reporting server", "Unpatched RCE", "End-of-life OS",
     4, 4, "avoid", 1, 4, "Infrastructure", "open", "Decommission and migrate."),
    ("Analytics data lake", "Unauthorised internal access", "Over-broad IAM roles",
     3, 4, "mitigate", 2, 3, "Data Governance", "treated", "Least-privilege review done."),
    ("Third-party analytics SaaS", "Data residency breach", "Data stored outside India",
     2, 4, "accept", 2, 4, "Legal", "accepted", "Risk accepted with DPA in place."),
]


def run_demo():
    print("Seeding ~8 sample information security risks (ISO 27005 style)...")
    risks = []
    for i, row in enumerate(DEMO_RISKS, 1):
        r = make_risk(row[0], row[1], row[2], row[3], row[4], row[5],
                      row[6], row[7], owner=row[8], status=row[9], notes=row[10])
        r["id"] = f"R-{i:03d}"
        risks.append(r)
    save_risks(risks)
    print_summary()
    render_heatmaps(risks)
    path = write_report()
    export_csv(os.path.join(BASE_DIR, "risks_export.csv"))
    print(f"\nMarkdown report: {os.path.basename(path)}")
    print("CSV export     : risks_export.csv")
    print("\nDemo complete.")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def build_parser():
    p = argparse.ArgumentParser(description="ISO 27005 information security risk register.")
    p.add_argument("--demo", action="store_true",
                   help="Seed ~8 risks and output the heat map + report.")
    sub = p.add_subparsers(dest="command")

    a = sub.add_parser("add", help="Add a risk")
    a.add_argument("--asset", required=True)
    a.add_argument("--threat", required=True)
    a.add_argument("--vuln", required=True)
    a.add_argument("--inherent-likelihood", type=int, required=True, choices=range(1, 6))
    a.add_argument("--inherent-impact", type=int, required=True, choices=range(1, 6))
    a.add_argument("--treatment", required=True, choices=TREATMENTS)
    a.add_argument("--residual-likelihood", type=int, required=True, choices=range(1, 6))
    a.add_argument("--residual-impact", type=int, required=True, choices=range(1, 6))
    a.add_argument("--owner", default="")
    a.add_argument("--status", default="open", choices=STATUSES)
    a.add_argument("--notes", default="")

    sub.add_parser("list", help="List all risks")
    sub.add_parser("summary", help="Print level counts")
    sub.add_parser("heatmap", help="Render inherent + residual heat maps")
    sub.add_parser("report", help="Write the Markdown report")

    e = sub.add_parser("export", help="Export risks to CSV")
    e.add_argument("--out", default="risks_export.csv")
    im = sub.add_parser("import", help="Import risks from CSV (replaces register)")
    im.add_argument("--in", dest="infile", required=True)

    return p


def _print_table(risks):
    if not risks:
        print("(no risks)")
        return
    cols = [("id", 6), ("asset", 28), ("inherent_score", 9), ("treatment", 10),
            ("residual_score", 9), ("residual_level", 9), ("status", 9)]
    header = "  ".join(name.ljust(w) for name, w in cols)
    print(header)
    print("-" * len(header))
    for r in risks:
        print("  ".join(str(r.get(name, "")).ljust(w) for name, w in cols))


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.demo:
            run_demo()
        elif args.command == "add":
            r = add_risk(asset=args.asset, threat=args.threat, vuln=args.vuln,
                         i_like=args.inherent_likelihood, i_imp=args.inherent_impact,
                         treatment=args.treatment,
                         r_like=args.residual_likelihood, r_imp=args.residual_impact,
                         owner=args.owner, status=args.status, notes=args.notes)
            print(f"Added {r['id']}: inherent {r['inherent_score']} ({r['inherent_level']}) "
                  f"-> residual {r['residual_score']} ({r['residual_level']})")
        elif args.command == "list":
            _print_table(load_risks())
        elif args.command == "summary":
            print_summary()
        elif args.command == "heatmap":
            render_heatmaps(load_risks())
        elif args.command == "report":
            print("Wrote", write_report())
        elif args.command == "export":
            n = export_csv(args.out)
            print(f"Exported {n} risks to {args.out}")
        elif args.command == "import":
            n = import_csv(args.infile)
            print(f"Imported {n} risks from {args.infile}")
        else:
            build_parser().print_help()
    except (ValueError, FileNotFoundError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
