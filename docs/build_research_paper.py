#!/usr/bin/env python3
"""Render docs/white-paper.md to docs/ComplyChain White Paper.pdf.

The Markdown file is the source of truth: it diffs cleanly in git, which the
previous Google Docs export did not. Run after editing the Markdown:

    python docs/build_white_paper.py

Supports the subset of Markdown the white paper uses: ATX headings, bullet
lists, pipe tables, fenced code blocks, and inline ``**bold**``/``*italic*``/
``` `code` ```.
"""
from __future__ import annotations

import html
import pathlib
import re

from reportlab.lib import colors
from reportlab.lib.enums import TA_JUSTIFY
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    HRFlowable,
    ListFlowable,
    ListItem,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

DOCS = pathlib.Path(__file__).resolve().parent
SRC = DOCS / "research-paper.md"
OUT = DOCS / "ComplyChain Research Paper V3.pdf"

ACCENT = colors.HexColor("#1F4E79")
RULE = colors.HexColor("#BFD3E6")
CODE_BG = colors.HexColor("#F4F6F8")

_ss = getSampleStyleSheet()
S = {
    "h1": ParagraphStyle("h1", parent=_ss["Title"], fontSize=22, leading=27,
                         textColor=ACCENT, alignment=0, spaceAfter=2),
    "meta": ParagraphStyle("meta", parent=_ss["Normal"], fontSize=8.5, leading=12.5,
                           textColor=colors.HexColor("#555555"), spaceAfter=2),
    "h2": ParagraphStyle("h2", parent=_ss["Heading2"], fontSize=13.5, leading=17,
                         textColor=ACCENT, spaceBefore=16, spaceAfter=6),
    "h3": ParagraphStyle("h3", parent=_ss["Heading3"], fontSize=10.8, leading=14,
                         textColor=ACCENT, spaceBefore=11, spaceAfter=4),
    "body": ParagraphStyle("body", parent=_ss["BodyText"], fontSize=9.8, leading=14.2,
                           alignment=TA_JUSTIFY, spaceAfter=7),
    "bullet": ParagraphStyle("bullet", parent=_ss["BodyText"], fontSize=9.8,
                             leading=13.6, spaceAfter=3),
    "code": ParagraphStyle("code", parent=_ss["Code"], fontSize=8.8, leading=12.4,
                           leftIndent=9, textColor=colors.HexColor("#222222")),
    "th": ParagraphStyle("th", parent=_ss["BodyText"], fontSize=8.6, leading=11.5,
                         textColor=colors.white, fontName="Helvetica-Bold",
                         spaceAfter=0),
    "td": ParagraphStyle("td", parent=_ss["BodyText"], fontSize=8.6, leading=11.5,
                         spaceAfter=0),
}


def inline(text: str) -> str:
    """Markdown inline spans -> reportlab mini-HTML, escaping first."""
    out = html.escape(text, quote=False)
    out = re.sub(r"`([^`]+)`", r'<font face="Courier" size="8.8">\1</font>', out)
    out = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", out)
    out = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<i>\1</i>", out)
    return out


def split_row(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split("|")]


def build() -> None:
    lines = SRC.read_text(encoding="utf-8").splitlines()
    flow: list = []
    i, n = 0, len(lines)

    while i < n:
        line = lines[i]

        if not line.strip():
            i += 1
            continue

        # Fenced code block
        if line.lstrip().startswith("```"):
            i += 1
            buf = []
            while i < n and not lines[i].lstrip().startswith("```"):
                buf.append(lines[i])
                i += 1
            i += 1
            body = "<br/>".join(html.escape(b, quote=False) or "&nbsp;" for b in buf)
            t = Table([[Paragraph(body, S["code"])]], colWidths=[6.5 * inch])
            t.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), CODE_BG),
                ("BOX", (0, 0), (-1, -1), 0.4, RULE),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]))
            flow += [t, Spacer(1, 9)]
            continue

        # Table
        if line.strip().startswith("|") and i + 1 < n and set(
            lines[i + 1].strip().replace("|", "").replace(":", "").strip()
        ) == {"-"}:
            header = split_row(line)
            i += 2
            rows = []
            while i < n and lines[i].strip().startswith("|"):
                rows.append(split_row(lines[i]))
                i += 1
            ncols = len(header)
            widths = ([3.5 * inch, 3.0 * inch] if ncols == 2
                      else [6.5 / ncols * inch] * ncols)
            data = [[Paragraph(inline(c), S["th"]) for c in header]]
            data += [[Paragraph(inline(c), S["td"]) for c in r] for r in rows]
            t = Table(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
            t.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), ACCENT),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1),
                 [colors.white, colors.HexColor("#F2F6FA")]),
                ("GRID", (0, 0), (-1, -1), 0.3, RULE),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]))
            flow += [t, Spacer(1, 10)]
            continue

        # Bullet list
        if line.lstrip().startswith("- "):
            items = []
            while i < n and lines[i].lstrip().startswith("- "):
                buf = lines[i].lstrip()[2:].strip()
                i += 1
                while i < n and lines[i].startswith("  ") and lines[i].strip() \
                        and not lines[i].lstrip().startswith("- "):
                    buf += " " + lines[i].strip()
                    i += 1
                items.append(ListItem(Paragraph(inline(buf), S["bullet"]),
                                      leftIndent=16))
            flow += [ListFlowable(items, bulletType="bullet", start="•",
                                  bulletFontSize=5, leftIndent=14),
                     Spacer(1, 7)]
            continue

        # Headings
        if line.startswith("### "):
            flow.append(Paragraph(inline(line[4:].strip()), S["h3"]))
            i += 1
            continue
        if line.startswith("## "):
            flow.append(Paragraph(inline(line[3:].strip()), S["h2"]))
            flow.append(HRFlowable(width="100%", thickness=0.6, color=RULE,
                                   spaceBefore=1, spaceAfter=7))
            i += 1
            continue
        if line.startswith("# "):
            flow.append(Paragraph(inline(line[2:].strip()), S["h1"]))
            i += 1
            # Metadata block: the first non-blank run after the title. Skip the
            # blank line that separates them, or the run is collected as an
            # ordinary space-joined paragraph and loses its line breaks.
            while i < n and not lines[i].strip():
                i += 1
            meta = []
            while i < n and lines[i].strip():
                meta.append(lines[i].strip())
                i += 1
            if meta:
                flow.append(Spacer(1, 4))
                flow.append(Paragraph("<br/>".join(inline(m) for m in meta),
                                      S["meta"]))
            flow.append(HRFlowable(width="100%", thickness=1.1, color=ACCENT,
                                   spaceBefore=9, spaceAfter=4))
            continue

        # Paragraph: join until blank line.
        buf = [line.strip()]
        i += 1
        while i < n and lines[i].strip() and not re.match(
            r"^(#|-\s|\||```)", lines[i].lstrip()
        ):
            buf.append(lines[i].strip())
            i += 1
        flow.append(Paragraph(inline(" ".join(buf)), S["body"]))

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#777777"))
        canvas.drawString(0.9 * inch, 0.55 * inch,
                          "ComplyChain Research Paper — Version 3")
        canvas.drawRightString(LETTER[0] - 0.9 * inch, 0.55 * inch,
                               "Page %d" % doc.page)
        canvas.restoreState()

    SimpleDocTemplate(
        str(OUT), pagesize=LETTER,
        leftMargin=0.9 * inch, rightMargin=0.9 * inch,
        topMargin=0.85 * inch, bottomMargin=0.85 * inch,
        title="ComplyChain Research Paper V3",
        author="Rana Ehtasham Ali",
        subject="Post-quantum audit architecture for regulatory compliance",
    ).build(flow, onFirstPage=footer, onLaterPages=footer)
    print("wrote %s" % OUT)


if __name__ == "__main__":
    build()
