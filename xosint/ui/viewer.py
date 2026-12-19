"""Full-screen results browser (Textual): arrow-key navigation, live search, detail pane."""
from __future__ import annotations

import json

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.widgets import DataTable, Footer, Header, Input, Static

from .. import AUTHOR, PRODUCT
from ..models import Investigation, plain

COLORS = {"confirmed": "green", "unverified": "yellow", "unavailable": "grey50", "failed": "red"}


def _short(value, limit: int = 70) -> str:
    return plain(value, limit)


class ResultsViewer(App):
    CSS = """
    Screen { background: #07090d; }
    Input { border: tall #1d2836; background: #0e131b; margin: 0 1; }
    Input:focus { border: tall #39ff88; }
    DataTable { height: 1fr; margin: 0 1; background: #07090d; }
    #detail { height: 12; margin: 0 1 1 1; padding: 0 1; border: round #1d2836; background: #0e131b; overflow-y: auto; }
    """
    BINDINGS = [
        Binding("q", "quit", "Quit"), Binding("slash", "search", "Search"),
        Binding("escape", "table", "Results"), Binding("ctrl+c", "quit", "Quit", show=False),
    ]

    def __init__(self, investigation: Investigation):
        super().__init__()
        self.investigation = investigation
        self.shown: list = []
        self.title = f"{PRODUCT} · {investigation.target}"
        self.sub_title = f"{investigation.id} · created by {AUTHOR}"

    def compose(self) -> ComposeResult:
        yield Header()
        yield Input(placeholder="Type to filter findings (module, title, value, status, source)", id="filter")
        with Vertical():
            yield DataTable(id="table", cursor_type="row", zebra_stripes=True)
            yield Static("", id="detail")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one(DataTable)
        table.add_columns("Module", "Finding", "Value", "Status", "Conf", "Severity")
        self.refill("")
        table.focus()

    def refill(self, text: str) -> None:
        text = text.lower()
        table = self.query_one(DataTable)
        table.clear()
        self.shown = []
        for finding in self.investigation.findings:
            blob = " ".join([finding.module, finding.title, _short(finding.value, 2000), finding.status,
                             finding.severity, " ".join(finding.sources)]).lower()
            if text and text not in blob:
                continue
            self.shown.append(finding)
            # Text objects, not strings: remote data must never be parsed as markup.
            table.add_row(Text(finding.module), Text(finding.title), Text(_short(finding.value)),
                          Text(finding.status, style=COLORS[finding.status]),
                          Text(str(finding.confidence or "-")), Text(finding.severity))
        self.show_detail(0)

    def show_detail(self, index: int) -> None:
        panel = self.query_one("#detail", Static)
        if not self.shown or not 0 <= index < len(self.shown):
            panel.update("No findings match the filter.")
            return
        f = self.shown[index]
        detail = {"subject": f.subject, "value": f.value, "evidence": f.evidence, "sources": f.sources,
                  "source_url": f.source_url, "remediation": f.remediation, "observed_at": f.observed_at}
        panel.update(Text(f"{f.title}\n" + json.dumps(detail, indent=2, ensure_ascii=False, default=str)))

    def on_input_changed(self, event: Input.Changed) -> None:
        self.refill(event.value)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self.query_one(DataTable).focus()

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        self.show_detail(event.cursor_row)

    def action_search(self) -> None:
        self.query_one(Input).focus()

    def action_table(self) -> None:
        self.query_one(DataTable).focus()
