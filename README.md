# ISO 27005 Risk Register

**An information security risk register following the ISO/IEC 27005 approach: a 5x5 likelihood x impact matrix, inherent vs residual risk, treatment tracking, a colour-coded heat-map, and a Markdown report.**

## Why this project

Risk assessment is the engine room of an ISO 27001 ISMS, and ISO/IEC 27005 is the standard that tells you how to run it. In my **GRC Analyst** role I ran information security risk assessments — identifying threats and vulnerabilities against assets, scoring likelihood and impact, and tracking treatments to a residual position leadership could sign off on. The recurring gap in spreadsheet-based registers is that they show *inherent* risk but rarely make the *residual* position and the treatment decision explicit, and they never produce the heat-map a steering committee actually wants to see. This tool does all of that from the command line, with a matrix and levels consistent with ISO 27005 practice.

## Features

- **5x5 risk matrix** — likelihood (1 Rare → 5 Almost certain) × impact (1 Negligible → 5 Severe), with automatic Low/Medium/High/Critical banding.
- **Inherent vs residual risk** — record the risk before and after treatment so the effect of controls is visible.
- **Treatment options** — mitigate / accept / transfer / avoid, plus owner and status (open / treated / accepted / closed).
- **Heat-map** — renders `heatmap_inherent.png` and `heatmap_residual.png` when matplotlib is available; **falls back to an ASCII grid** with zero dependencies.
- **Markdown report** — `risk_report.md` with a residual-risk summary, a full register table, and per-risk detail.
- **CSV import / export** — round-trip the register for sharing or bulk editing.
- **`--demo`** — seeds 9 realistic risks and produces the heat-maps, report, and CSV.

## Tech stack

- Python 3.8+ (standard library for the register, scoring, ASCII heat-map, report, and CSV).
- Optional: matplotlib for PNG heat-maps.

## Installation

```bash
git clone https://github.com/arpitgupta369/iso27005-risk-register.git
cd iso27005-risk-register

# Core tool needs nothing. For PNG heat-maps:
pip install -r requirements.txt
```

## Usage

```bash
python risk_register.py --demo
```

Expected output (abridged):

```
=== ISO 27005 Risk Register ===
 Risks: 9
 Inherent : Critical 2  High 5  Medium 2  Low 0
 Residual : Critical 0  High 0  Medium 7  Low 2

Heat-maps written (matplotlib):
  inherent: heatmap_inherent.png
  residual: heatmap_residual.png

Markdown report: risk_report.md
```

Add a risk and regenerate outputs:

```bash
python risk_register.py add \
  --asset "Payroll database" --threat "Data exfiltration" --vuln "Weak access control" \
  --inherent-likelihood 4 --inherent-impact 5 --treatment mitigate \
  --residual-likelihood 2 --residual-impact 4 --owner "HR IT" --notes "MFA + RBAC added"

python risk_register.py list
python risk_register.py heatmap        # ASCII grid if matplotlib absent
python risk_register.py report
python risk_register.py export --out risks.csv
python risk_register.py import --in risks.csv
```

## Project structure

```
iso27005-risk-register/
├── risk_register.py        # register, scoring, heat-map, report, CSV I/O
├── risks.json              # generated: the persisted register
├── risk_report.md          # generated: Markdown report
├── heatmap_inherent.png    # generated (matplotlib)
├── heatmap_residual.png    # generated (matplotlib)
├── risks_export.csv        # generated: CSV export
├── requirements.txt
├── README.md
├── LICENSE
└── .gitignore
```

## Disclaimer

This tool is provided for **educational and authorised internal risk-management use only**. The matrix banding and default parameters follow common ISO/IEC 27005-aligned practice but should be calibrated to your organisation's risk-acceptance criteria before operational use. It is a management aid, not a substitute for a formally approved risk assessment methodology.

---

Built by **Arpit Gupta** — [LinkedIn](https://linkedin.com/in/arpit-gupta-060b302a7/) · [GitHub](https://github.com/arpitgupta369)
