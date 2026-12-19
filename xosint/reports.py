"""Report generation: JSON, CSV, interactive HTML, PDF and STIX 2.1."""
from __future__ import annotations

import csv
import html
import io
import json
from pathlib import Path

from . import AUTHOR, EDITION, PRODUCT, __version__, paths, stix
from .models import Finding, Investigation, plain

FORMATS = ("html", "json", "csv", "pdf", "stix")
STATUS_LABEL = {"confirmed": "Confirmed", "unverified": "Unverified", "unavailable": "Unavailable", "failed": "Failed"}


def _text(value, limit: int | None = None) -> str:
    return plain(value, limit)


def to_json(inv: Investigation) -> str:
    return json.dumps(inv.to_dict(), indent=2, ensure_ascii=False, default=str)


def _csv_safe(text: str) -> str:
    # Neutralise spreadsheet formula injection from untrusted remote data.
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def to_csv(inv: Investigation) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["investigation_id", "target", "module", "category", "title", "subject", "value", "status",
                     "confidence", "severity", "sources", "source_url", "remediation", "observed_at"])
    for f in inv.findings:
        writer.writerow([_csv_safe(str(cell)) for cell in (
            inv.id, inv.target, f.module, f.category, f.title, f.subject, _text(f.value), f.status, f.confidence,
            f.severity, "; ".join(f.sources), f.source_url, f.remediation, f.observed_at)])
    return buffer.getvalue()


_CSS = """
:root{--bg:#07090d;--panel:#0e131b;--line:#1d2836;--text:#d7e3f0;--dim:#7d8fa5;--accent:#39ff88;--cyan:#4de1ff;
--confirmed:#39ff88;--unverified:#ffd166;--unavailable:#7d8fa5;--failed:#ff5c7a;--high:#ff5c7a;--medium:#ffa94d;--low:#ffd166}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
.wrap{max-width:1180px;margin:0 auto;padding:32px 20px 64px}
header{border-bottom:1px solid var(--line);padding-bottom:20px;margin-bottom:28px}
.brand{font:700 13px/1 ui-monospace,Consolas,monospace;letter-spacing:.18em;color:var(--accent)}
.by{font:12px ui-monospace,Consolas,monospace;letter-spacing:.14em;color:var(--cyan);margin-top:6px}
h1{font-size:28px;margin:18px 0 6px;overflow-wrap:anywhere}h2{font-size:17px;margin:36px 0 12px;color:var(--cyan);letter-spacing:.04em}
.meta{color:var(--dim);font-size:13px}.meta b{color:var(--text);font-weight:600}
.stats{display:flex;flex-wrap:wrap;gap:10px;margin:18px 0}.stat{border:1px solid var(--line);background:var(--panel);padding:10px 16px;border-radius:6px;min-width:120px}
.stat b{display:block;font-size:24px}.stat span{font-size:12px;color:var(--dim);text-transform:uppercase;letter-spacing:.08em}
.summary{background:var(--panel);border-left:3px solid var(--accent);padding:14px 18px;border-radius:4px}.summary p{margin:4px 0}
.tools{display:flex;flex-wrap:wrap;gap:10px;margin:14px 0;position:sticky;top:0;background:var(--bg);padding:10px 0;z-index:2}
input,select{background:var(--panel);border:1px solid var(--line);color:var(--text);padding:9px 12px;border-radius:6px;font:inherit}
input{flex:1;min-width:220px}input:focus,select:focus{outline:2px solid var(--accent);outline-offset:1px}
table{width:100%;border-collapse:collapse;font-size:14px}th{text-align:left;color:var(--dim);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.07em;padding:8px 10px;border-bottom:1px solid var(--line)}
td{padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
.tag{display:inline-block;font:600 11px ui-monospace,Consolas,monospace;padding:2px 7px;border-radius:3px;border:1px solid currentColor;white-space:nowrap}
.confirmed{color:var(--confirmed)}.unverified{color:var(--unverified)}.unavailable{color:var(--unavailable)}.failed{color:var(--failed)}
.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}.info{color:var(--dim)}
details summary{cursor:pointer;color:var(--cyan);font-size:13px}pre{background:#05070a;border:1px solid var(--line);padding:10px;border-radius:4px;overflow:auto;font-size:12.5px;white-space:pre-wrap;overflow-wrap:anywhere}
.fix{color:var(--dim);font-size:13px;margin-top:4px}a{color:var(--cyan)}.none{color:var(--dim);padding:18px 0}
footer{margin-top:48px;color:var(--dim);font-size:12px;border-top:1px solid var(--line);padding-top:16px}
@media print{body{background:#fff;color:#000}.tools{display:none}}
"""
_JS = """
const q=document.getElementById('q'),st=document.getElementById('st'),sv=document.getElementById('sv'),
rows=[...document.querySelectorAll('#findings tbody tr')],count=document.getElementById('count');
function apply(){const t=q.value.toLowerCase();let n=0;rows.forEach(r=>{const ok=(!t||r.dataset.text.includes(t))&&
(!st.value||r.dataset.status===st.value)&&(!sv.value||r.dataset.severity===sv.value);r.hidden=!ok;if(ok)n++});
count.textContent=n+' of '+rows.length+' findings';document.getElementById('none').hidden=n>0}
[q,st,sv].forEach(e=>e.addEventListener('input',apply));apply();
"""


def _row(f: Finding) -> str:
    e = html.escape
    detail = {"subject": f.subject, "value": f.value, "evidence": f.evidence, "sources": f.sources,
              "source_url": f.source_url, "observed_at": f.observed_at}
    pretty = json.dumps(detail, indent=2, ensure_ascii=False, default=str)
    search = " ".join([f.module, f.category, f.title, f.subject, _text(f.value), " ".join(f.sources), f.status, f.severity]).lower()
    link = f' <a href="{e(f.source_url, quote=True)}" rel="noopener noreferrer nofollow">source</a>' \
        if f.source_url.startswith(("https://", "http://")) else ""
    fix = f'<div class="fix"><b>Remediation:</b> {e(f.remediation)}</div>' if f.remediation else ""
    return (
        f'<tr data-status="{f.status}" data-severity="{f.severity}" data-text="{e(search, quote=True)}">'
        f"<td>{e(f.module)}<br><span class=\"meta\">{e(f.category)}</span></td>"
        f"<td><b>{e(f.title)}</b><div>{e(_text(f.value, 400))}</div>{fix}"
        f"<details><summary>Technical details</summary><pre>{e(pretty)}</pre></details></td>"
        f'<td><span class="tag {f.status}">{STATUS_LABEL[f.status]}</span></td>'
        f"<td>{f.confidence if f.confidence else '&ndash;'}</td>"
        f'<td><span class="tag {f.severity}">{f.severity}</span></td>'
        f"<td>{e('; '.join(f.sources) or '-')}{link}</td></tr>"
    )


def to_html(inv: Investigation) -> str:
    e = html.escape
    summary = inv.summary()
    counts = summary["counts"]
    stats = "".join(f'<div class="stat"><b class="{k}">{v}</b><span>{STATUS_LABEL[k]}</span></div>' for k, v in counts.items())
    obs = inv.observations()
    obs_rows = "".join(
        f'<tr><td><span class="tag {f.severity}">{f.severity}</span></td><td><b>{e(f.title)}</b> &mdash; {e(_text(f.value, 220))}</td>'
        f"<td>{e(f.remediation or 'No specific action suggested.')}</td></tr>" for f in obs)
    runs = "".join(f"<tr><td>{e(r.module)}</td><td>{e(r.target)}</td><td>{e(r.status)}</td><td>{r.findings}</td>"
                   f"<td>{r.duration_ms} ms</td><td>{e(r.error)}</td></tr>" for r in inv.runs)
    sources = sorted({s for f in inv.findings for s in f.sources})
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>{e(PRODUCT)} report {e(inv.id)}</title><style>{_CSS}</style></head><body><div class="wrap">
<header><div class="brand">{e(PRODUCT)} &middot; {e(EDITION)}</div><div class="by">CREATED BY {e(AUTHOR)}</div>
<h1>{e(inv.target)}</h1>
<div class="meta">Investigation <b>{e(inv.id)}</b> &middot; type <b>{e(inv.target_type)}</b> &middot; started <b>{e(inv.started_at)}</b>
&middot; finished <b>{e(inv.finished_at)}</b> &middot; authorization declared: <b>{'yes' if inv.authorized else 'no'}</b></div></header>
<h2>Executive summary</h2><div class="summary">{''.join(f'<p>{e(t)}</p>' for t in summary['text'])}</div>
<div class="stats">{stats}</div>
<h2>Security observations and remediation</h2>
{f'<table><thead><tr><th>Severity</th><th>Observation</th><th>Recommended remediation</th></tr></thead><tbody>{obs_rows}</tbody></table>' if obs else '<div class="none">No security observations were raised.</div>'}
<h2>Technical findings and evidence</h2>
<div class="tools"><input id="q" type="search" placeholder="Search findings, values, sources..." aria-label="Search findings">
<select id="st" aria-label="Filter by status"><option value="">All statuses</option>{''.join(f'<option value="{k}">{v}</option>' for k, v in STATUS_LABEL.items())}</select>
<select id="sv" aria-label="Filter by severity"><option value="">All severities</option><option>high</option><option>medium</option><option>low</option><option>info</option></select>
<span class="meta" id="count" style="align-self:center"></span></div>
<table id="findings"><thead><tr><th>Module</th><th>Finding</th><th>Status</th><th>Confidence</th><th>Severity</th><th>Source</th></tr></thead>
<tbody>{''.join(_row(f) for f in inv.findings)}</tbody></table><div class="none" id="none" hidden>No findings match the filter.</div>
<h2>Module execution</h2><table><thead><tr><th>Module</th><th>Target</th><th>Result</th><th>Findings</th><th>Duration</th><th>Note</th></tr></thead><tbody>{runs}</tbody></table>
<h2>Information sources</h2><p class="meta">{e(', '.join(sources) or 'None')}</p>
<h2>How to read this report</h2><p class="meta"><b>Confirmed</b>: observed directly or stated by an authoritative source.
<b>Unverified</b>: a candidate or heuristic that was not independently checked. <b>Unavailable</b>: could not be obtained
(no API key, not authorized, or not supported). <b>Failed</b>: the query was attempted and returned an error.
Confidence is a 0-100 estimate of how reliable the evidence type is.</p>
<footer>{e(PRODUCT)} {e(EDITION)} v{e(__version__)} &middot; Created by {e(AUTHOR)} &middot; For authorized security research only.</footer>
</div><script>{_JS}</script></body></html>"""


def to_pdf(inv: Investigation, path: Path) -> None:
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError:
        raise RuntimeError("PDF export needs the 'reportlab' package. Run install.sh.") from None
    from xml.sax.saxutils import escape

    base = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=base["BodyText"], fontSize=8.5, leading=11)
    small = ParagraphStyle("small", parent=body, fontSize=7.5, leading=9.5, textColor=colors.HexColor("#555555"))
    h1 = ParagraphStyle("h1", parent=base["Title"], fontSize=18, leading=22, alignment=0, spaceAfter=2)
    h2 = ParagraphStyle("h2", parent=base["Heading2"], fontSize=12, textColor=colors.HexColor("#0a7d4f"), spaceBefore=12)
    brand = ParagraphStyle("brand", parent=body, fontName="Helvetica-Bold", fontSize=9, textColor=colors.HexColor("#0a7d4f"))
    tone = {"confirmed": "#0a7d4f", "unverified": "#a86b00", "unavailable": "#666666", "failed": "#c0263f",
            "high": "#c0263f", "medium": "#c05a00", "low": "#a86b00", "info": "#666666"}

    def p(text, style=body):
        return Paragraph(escape(str(text)), style)

    def tag(word):
        return Paragraph(f'<font color="{tone[word]}"><b>{escape(word)}</b></font>', body)

    grid = TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cccccc")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef5f1")), ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 8), ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ])
    summary = inv.summary()
    story = [p(f"{PRODUCT} · {EDITION}", brand), p(f"CREATED BY {AUTHOR}", small), Spacer(1, 6),
             p(f"Intelligence report: {_text(inv.target, 90)}", h1),
             p(f"Investigation {inv.id} · type {inv.target_type} · started {inv.started_at} · finished {inv.finished_at} · "
               f"authorization declared: {'yes' if inv.authorized else 'no'}", small),
             p("Executive summary", h2)] + [p(line) for line in summary["text"]]
    obs = inv.observations()
    story.append(p("Security observations and recommended remediation", h2))
    if obs:
        rows = [["Severity", "Observation", "Remediation"]] + [
            [tag(f.severity), p(f"{f.title}: {_text(f.value, 260)}"), p(f.remediation or "No specific action suggested.")] for f in obs]
        story.append(Table(rows, colWidths=[18 * mm, 82 * mm, 80 * mm], style=grid, repeatRows=1))
    else:
        story.append(p("No security observations were raised."))
    story.append(p("Technical findings and evidence", h2))
    rows = [["Module", "Finding", "Status", "Conf.", "Source"]]
    for f in inv.findings:
        subject = f" [{f.subject}]" if f.subject and f.subject != inv.target else ""
        rows.append([p(f.module, small), p(f"{f.title}{subject}: {_text(f.value, 420)}"), tag(f.status),
                     p(f.confidence or "-", small), p(_text("; ".join(f.sources) or "-", 80), small)])
    story.append(Table(rows, colWidths=[20 * mm, 96 * mm, 22 * mm, 11 * mm, 31 * mm], style=grid, repeatRows=1))
    story.append(p("Module execution", h2))
    rows = [["Module", "Target", "Result", "Findings", "Duration"]] + [
        [p(r.module, small), p(_text(r.target, 60), small), p(r.status + (f" ({r.error})" if r.error else ""), small),
         p(r.findings, small), p(f"{r.duration_ms} ms", small)] for r in inv.runs]
    story.append(Table(rows, colWidths=[28 * mm, 62 * mm, 52 * mm, 16 * mm, 22 * mm], style=grid, repeatRows=1))
    story.append(p("Information sources", h2))
    story.append(p(", ".join(sorted({s for f in inv.findings for s in f.sources})) or "None", small))
    story.append(Spacer(1, 8))
    story.append(p("Confirmed: observed directly or stated by an authoritative source. Unverified: a candidate or heuristic "
                   "not independently checked. Unavailable: could not be obtained. Failed: the query errored. Long values are "
                   "shortened here; the JSON report holds the complete evidence.", small))

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#777777"))
        canvas.drawString(15 * mm, 9 * mm, f"{PRODUCT} {EDITION} v{__version__} · Created by {AUTHOR} · {inv.id}")
        canvas.drawRightString(A4[0] - 15 * mm, 9 * mm, f"Page {doc.page}")
        canvas.restoreState()

    SimpleDocTemplate(str(path), pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm, bottomMargin=16 * mm,
                      title=f"{PRODUCT} report {inv.id}", author=AUTHOR).build(story, onFirstPage=footer, onLaterPages=footer)


def export(inv: Investigation, formats, directory: Path | None = None) -> dict[str, Path]:
    """Write the requested formats and return {format: path}."""
    directory = Path(directory) if directory else paths.reports_dir()
    directory.mkdir(parents=True, exist_ok=True)
    written = {}
    for fmt in formats:
        if fmt not in FORMATS:
            raise ValueError(f"Unknown report format: {fmt}")
        path = directory / (f"{inv.id}.stix.json" if fmt == "stix" else f"{inv.id}.{fmt}")
        if fmt == "pdf":
            to_pdf(inv, path)
        else:
            text = {"json": to_json, "csv": to_csv, "html": to_html,
                    "stix": lambda i: json.dumps(stix.bundle(i), indent=2)}[fmt](inv)
            path.write_text(text, encoding="utf-8", newline="\n")
        try:
            path.chmod(0o600)
        except OSError:
            pass
        written[fmt] = path
    return written
