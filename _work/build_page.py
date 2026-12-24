#!/usr/bin/env python3
"""Build the before/after comparison page from report-derived data.

Inputs (all new files under _work; the original presentation page is never read/written):
  _work/rules_rows.json
  _work/orig_style.css
  _work/page_src/*.html, page.css, page.js

Output:
  standard-code-review-before-after.html (workspace root)
"""
from __future__ import annotations

import html
import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / "_work"
SRC = WORK / "page_src"
OUT = ROOT / "standard-code-review-before-after.html"

OLD_REDLINES = {"2.4.1", "2.6.1", "2.6.2", "2.6.5", "2.7.1", "2.7.2", "2.7.3", "2.8.4"}
NEW_REDLINES = {"2.6.1", "2.6.2", "2.6.5", "2.7.1", "2.7.3", "2.8.4"}


def verdict_tag(value: str) -> str:
    cls = {
        "符合": "tag tag-green",
        "不符合": "tag tag-red",
        "不适用": "tag tag-gray",
        "待人工确认": "tag tag-amber",
    }[value]
    return f'<span class="{cls}">{html.escape(value)}</span>'


def build_rule_rows(rows):
    if len(rows) != 41:
        raise SystemExit(f"expected 41 rows, got {len(rows)}")
    old_counts = Counter(r[2] for r in rows)
    new_counts = Counter(r[3] for r in rows)
    if old_counts != Counter({"不符合": 18, "符合": 10, "不适用": 10, "待人工确认": 3}):
        raise SystemExit(f"unexpected old verdict counts: {old_counts}")
    if new_counts != Counter({"符合": 16, "不符合": 12, "不适用": 10, "待人工确认": 3}):
        raise SystemExit(f"unexpected new verdict counts: {new_counts}")
    flips = [r[0] for r in rows if r[2] == "不符合" and r[3] == "符合"]
    if flips != ["2.2.3", "2.3.2", "2.4.1", "2.5.1", "2.5.2", "2.7.2"]:
        raise SystemExit(f"unexpected flips: {flips}")
    if any(r[3] == "不符合" and r[2] != "不符合" for r in rows):
        raise SystemExit("found a newly non-compliant rule; page copy says there are none")
    if any(r[4] != r[5] for r in rows):
        raise SystemExit("rule level changed between audits; page copy assumes stable levels")

    out = []
    for clause, title, old_v, new_v, old_lvl, new_lvl, old_grade, new_grade in rows:
        changed = old_v != new_v
        if changed:
            change_kind = "flip"
            classes = "rule-flip"
        elif new_v == "不符合":
            change_kind = "still"
            classes = "rule-still-red" if clause in NEW_REDLINES else "rule-still"
        else:
            change_kind = "same"
            classes = ""
        title_html = html.escape(title)
        flag_tags = []
        if clause in OLD_REDLINES:
            flag_tags.append('<span class="category-tag before">上次红线</span>')
        if clause in NEW_REDLINES:
            flag_tags.append('<span class="category-tag after">本次红线</span>')
        if flag_tags:
            title_html += ' <span class="tag-row" style="display:inline-flex;vertical-align:middle;margin-left:4px">' + "".join(flag_tags) + "</span>"

        if change_kind == "flip":
            action = '<span class="tag tag-green">转为符合</span>'
        elif change_kind == "still":
            action = '<span class="tag tag-red">仍不符合</span>'
        else:
            action = '<span class="small" style="color:var(--faint)">—</span>'

        level_html = html.escape(f"L{old_lvl}") if old_lvl == new_lvl else html.escape(f"L{old_lvl}→L{new_lvl}")
        out.append(
            f'<tr data-old="{html.escape(old_v)}" data-new="{html.escape(new_v)}" '
            f'data-level="L{html.escape(str(old_lvl))}" data-change="{change_kind}" '
            f'data-changed="{"1" if changed else "0"}" data-redline="{"1" if clause in NEW_REDLINES else "0"}" class="{classes}">'
            f'<td class="mono">{html.escape(clause)}</td>'
            f'<td>{title_html}</td>'
            f'<td>{level_html}</td>'
            f'<td>{verdict_tag(old_v)}</td>'
            f'<td>{verdict_tag(new_v)}</td>'
            f'<td><span class="grade-old"><span class="grade-lab">上次</span>{html.escape(old_grade)}</span><br>'
            f'<span class="grade-new"><span class="grade-lab">本次</span>{html.escape(new_grade)}</span></td>'
            f'<td>{action}</td></tr>'
        )
    return "\n".join(out), flips


def main():
    rows = json.loads((WORK / "rules_rows.json").read_text(encoding="utf-8"))
    rule_rows, flips = build_rule_rows(rows)
    base_css = (WORK / "orig_style.css").read_text(encoding="utf-8").strip()
    page_css = (SRC / "page.css").read_text(encoding="utf-8").strip()
    page_js = (SRC / "page.js").read_text(encoding="utf-8").strip()

    parts = [SRC / n for n in [
        "00_overview.html", "01_method.html", "02_dashboard.html", "03_flips.html",
        "04_residual.html", "05_chains.html", "06_bugs.html", "07_matrix.html",
        "08_coverage.html", "09_priorities.html",
    ]]
    for part in parts:
        if not part.exists():
            raise SystemExit(f"missing fragment: {part}")
    sections = "\n".join(p.read_text(encoding="utf-8").strip() for p in parts)

    page = (SRC / "shell_top.html").read_text(encoding="utf-8")
    page = page.replace("/*__BASE_CSS__*/", base_css)
    page = page.replace("/*__PAGE_CSS__*/", page_css)
    page += "\n" + sections + "\n"
    page += (SRC / "footer.html").read_text(encoding="utf-8")
    page = page.replace("/*__PAGE_JS__*/", page_js)
    page = page.replace("<!--__RULE_ROWS__-->", rule_rows)

    if "/*__" in page or "<!--__RULE_ROWS__-->" in page:
        raise SystemExit("unreplaced build marker remains")

    # ---- structural checks ----
    ids = re.findall(r'\sid="([^"]+)"', page)
    duplicates = [k for k, v in Counter(ids).items() if v > 1]
    if duplicates:
        raise SystemExit(f"duplicate ids: {duplicates}")

    fragments = re.findall(r'<section class="content-section" id="([^"]+)" data-title="([^"]+)"', page)
    if len(fragments) != 10:
        raise SystemExit(f"expected 10 sections, got {len(fragments)}")

    missing_targets = []
    for target in sorted(set(re.findall(r'href="#([^"]+)"', page))):
        if target not in ids:
            missing_targets.append(target)
    if missing_targets:
        raise SystemExit(f"missing hash targets: {missing_targets}")

    if re.search(r'<(?:script|link|img)\b[^>]+\b(?:src|href)="https?://', page) or "@import" in page:
        raise SystemExit("page embeds an external resource")

    # Every matrix row is present and the data attributes are coherent.
    rows_html = re.findall(r'<tr data-old="[^"]+" data-new="[^"]+"', page)
    if len(rows_html) != 41:
        raise SystemExit(f"expected 41 rule rows in output, got {len(rows_html)}")
    if page.count('class="rule-flip"') != 6:
        raise SystemExit("expected 6 flip rows")
    if page.count("本次红线") < 6:
        raise SystemExit("missing redline marks")

    OUT.write_text(page, encoding="utf-8")
    print(f"wrote {OUT} ({OUT.stat().st_size:,} bytes, {len(page.splitlines())} lines)")
    print("sections:", ", ".join(f"{i} {t}" for i, t in fragments))
    print("flips:", ", ".join(flips))
    print("redline rows old/new:", len(OLD_REDLINES), "/", len(NEW_REDLINES))
    print("rule row data attributes: 41; duplicate ids: 0; missing hash targets: 0")
    print("external resources: 0")


if __name__ == "__main__":
    main()
