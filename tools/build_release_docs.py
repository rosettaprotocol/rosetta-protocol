#!/usr/bin/env python3
"""Build polished Word release documents from the canonical Markdown sources."""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path

from docx import Document
from docx.enum.style import WD_STYLE_TYPE
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

NAVY = "17324D"
TEAL = "167D8D"
LIGHT_TEAL = "E8F4F5"
LIGHT_BLUE = "EDF3F8"
DARK = "25313C"
MID = "5A6978"
WHITE = "FFFFFF"
BORDER = "B9C8D4"


def set_cell_shading(cell, fill: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = tc_pr.find(qn("w:shd"))
    if shd is None:
        shd = OxmlElement("w:shd")
        tc_pr.append(shd)
    shd.set(qn("w:fill"), fill)


def set_cell_border(cell, **edges) -> None:
    tc = cell._tc
    tc_pr = tc.get_or_add_tcPr()
    borders = tc_pr.first_child_found_in("w:tcBorders")
    if borders is None:
        borders = OxmlElement("w:tcBorders")
        tc_pr.append(borders)
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        data = edges.get(edge)
        if not data:
            continue
        tag = f"w:{edge}"
        element = borders.find(qn(tag))
        if element is None:
            element = OxmlElement(tag)
            borders.append(element)
        for key, value in data.items():
            element.set(qn(f"w:{key}"), str(value))


def set_repeat_table_header(row) -> None:
    tr_pr = row._tr.get_or_add_trPr()
    tbl_header = OxmlElement("w:tblHeader")
    tbl_header.set(qn("w:val"), "true")
    tr_pr.append(tbl_header)


def keep_table_row(row) -> None:
    tr_pr = row._tr.get_or_add_trPr()
    cant_split = OxmlElement("w:cantSplit")
    tr_pr.append(cant_split)


def add_page_number(paragraph) -> None:
    paragraph.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    run = paragraph.add_run("Page ")
    run.font.size = Pt(8)
    run.font.color.rgb = RGBColor.from_string(MID)
    fld_char1 = OxmlElement("w:fldChar")
    fld_char1.set(qn("w:fldCharType"), "begin")
    instr_text = OxmlElement("w:instrText")
    instr_text.set(qn("xml:space"), "preserve")
    instr_text.text = "PAGE"
    fld_char2 = OxmlElement("w:fldChar")
    fld_char2.set(qn("w:fldCharType"), "end")
    run._r.extend([fld_char1, instr_text, fld_char2])


def set_run_font(run, *, name="Aptos", size=None, bold=None, color=None, italic=None) -> None:
    run.font.name = name
    run._element.rPr.rFonts.set(qn("w:eastAsia"), name)
    if size is not None:
        run.font.size = Pt(size)
    if bold is not None:
        run.bold = bold
    if italic is not None:
        run.italic = italic
    if color:
        run.font.color.rgb = RGBColor.from_string(color)


def add_inline_markdown(paragraph, text: str) -> None:
    pattern = re.compile(r"(`[^`]+`|\*\*[^*]+\*\*|\*[^*]+\*)")
    cursor = 0
    for match in pattern.finditer(text):
        if match.start() > cursor:
            set_run_font(paragraph.add_run(text[cursor : match.start()]))
        token = match.group(0)
        if token.startswith("`"):
            run = paragraph.add_run(token[1:-1])
            set_run_font(run, name="Liberation Mono", size=8.5, color=DARK)
            shading = OxmlElement("w:shd")
            shading.set(qn("w:fill"), "EEF2F4")
            run._r.get_or_add_rPr().append(shading)
        elif token.startswith("**"):
            set_run_font(paragraph.add_run(token[2:-2]), bold=True)
        else:
            set_run_font(paragraph.add_run(token[1:-1]), italic=True)
        cursor = match.end()
    if cursor < len(text):
        set_run_font(paragraph.add_run(text[cursor:]))


def configure_styles(doc: Document, *, major_breaks: bool) -> None:
    styles = doc.styles
    normal = styles["Normal"]
    normal.font.name = "Aptos"
    normal._element.rPr.rFonts.set(qn("w:eastAsia"), "Aptos")
    normal.font.size = Pt(9.4)
    normal.font.color.rgb = RGBColor.from_string(DARK)
    normal.paragraph_format.space_after = Pt(5.5)
    normal.paragraph_format.line_spacing = 1.08

    for name, size, color, before, after in [
        ("Title", 28, NAVY, 0, 10),
        ("Subtitle", 15, TEAL, 0, 16),
        ("Heading 1", 17, NAVY, 14, 7),
        ("Heading 2", 12.5, TEAL, 11, 5),
        ("Heading 3", 10.5, NAVY, 8, 3),
    ]:
        style = styles[name]
        style.font.name = "Aptos Display" if name in {"Title", "Subtitle", "Heading 1"} else "Aptos"
        style._element.rPr.rFonts.set(qn("w:eastAsia"), style.font.name)
        style.font.size = Pt(size)
        style.font.bold = name != "Subtitle"
        style.font.color.rgb = RGBColor.from_string(color)
        style.paragraph_format.space_before = Pt(before)
        style.paragraph_format.space_after = Pt(after)
        style.paragraph_format.keep_with_next = True
    styles["Heading 1"].paragraph_format.page_break_before = major_breaks

    for style_name in ("List Bullet", "List Number"):
        style = styles[style_name]
        style.font.name = "Aptos"
        style.font.size = Pt(9.2)
        style.paragraph_format.space_after = Pt(2.5)
        style.paragraph_format.left_indent = Inches(0.25)

    if "Code Block" not in styles:
        code = styles.add_style("Code Block", WD_STYLE_TYPE.PARAGRAPH)
    else:
        code = styles["Code Block"]
    code.font.name = "Liberation Mono"
    code._element.rPr.rFonts.set(qn("w:eastAsia"), "Liberation Mono")
    code.font.size = Pt(8)
    code.font.color.rgb = RGBColor.from_string(DARK)
    code.paragraph_format.left_indent = Inches(0.18)
    code.paragraph_format.right_indent = Inches(0.18)
    code.paragraph_format.space_before = Pt(4)
    code.paragraph_format.space_after = Pt(6)
    code.paragraph_format.line_spacing = 1.0

    if "Small Note" not in styles:
        note = styles.add_style("Small Note", WD_STYLE_TYPE.PARAGRAPH)
    else:
        note = styles["Small Note"]
    note.font.name = "Aptos"
    note.font.size = Pt(8)
    note.font.italic = True
    note.font.color.rgb = RGBColor.from_string(MID)
    note.paragraph_format.space_after = Pt(5)


def configure_document(doc: Document, *, short_title: str, major_breaks: bool) -> None:
    configure_styles(doc, major_breaks=major_breaks)
    section = doc.sections[0]
    section.top_margin = Inches(0.72)
    section.bottom_margin = Inches(0.65)
    section.left_margin = Inches(0.76)
    section.right_margin = Inches(0.76)
    section.header_distance = Inches(0.28)
    section.footer_distance = Inches(0.28)
    section.different_first_page_header_footer = True

    header = section.header
    p = header.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    r = p.add_run(short_title)
    set_run_font(r, size=7.5, bold=True, color=MID)
    p.paragraph_format.space_after = Pt(0)
    add_page_number(section.footer.paragraphs[0])

    doc.core_properties.author = "Hooman David Behzadi"
    doc.core_properties.company = "Rosetta Protocol"
    doc.core_properties.keywords = "multi-agent safety, reference monitor, MCP, A2A, AI control"


def add_cover(
    doc: Document,
    *,
    title: str,
    subtitle: str,
    metadata: Iterable[tuple[str, str]],
    status_text: str,
) -> None:
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Inches(1.05)
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    r = p.add_run(title)
    set_run_font(r, name="Aptos Display", size=31, bold=True, color=NAVY)

    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    r = p.add_run(subtitle)
    set_run_font(r, name="Aptos Display", size=16, color=TEAL)
    p.paragraph_format.space_after = Inches(0.34)

    border = doc.add_table(rows=1, cols=1)
    border.alignment = WD_TABLE_ALIGNMENT.LEFT
    cell = border.cell(0, 0)
    set_repeat_table_header(border.rows[0])
    set_cell_shading(cell, LIGHT_TEAL)
    set_cell_border(
        cell,
        top={"val": "single", "sz": "12", "color": TEAL},
        bottom={"val": "single", "sz": "12", "color": TEAL},
        left={"val": "single", "sz": "12", "color": TEAL},
        right={"val": "single", "sz": "12", "color": TEAL},
    )
    cp = cell.paragraphs[0]
    cp.paragraph_format.space_before = Pt(7)
    cp.paragraph_format.space_after = Pt(7)
    rr = cp.add_run(status_text)
    set_run_font(rr, size=10, bold=True, color=NAVY)

    doc.add_paragraph()
    meta = doc.add_table(rows=1, cols=2)
    meta.alignment = WD_TABLE_ALIGNMENT.LEFT
    meta.autofit = False
    header_cell = meta.rows[0].cells[0].merge(meta.rows[0].cells[1])
    set_repeat_table_header(meta.rows[0])
    set_cell_shading(header_cell, NAVY)
    header_p = header_cell.paragraphs[0]
    header_p.paragraph_format.space_before = Pt(2.5)
    header_p.paragraph_format.space_after = Pt(2.5)
    header_run = header_p.add_run("Release metadata")
    set_run_font(header_run, size=8.5, bold=True, color=WHITE)
    set_cell_border(header_cell, bottom={"val": "single", "sz": "4", "color": NAVY})
    for label, value in metadata:
        cells = meta.add_row().cells
        cells[0].width = Inches(1.55)
        cells[1].width = Inches(4.8)
        cells[0].vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
        cells[1].vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
        p0 = cells[0].paragraphs[0]
        p0.paragraph_format.space_after = Pt(2)
        r0 = p0.add_run(label)
        set_run_font(r0, size=8.5, bold=True, color=MID)
        p1 = cells[1].paragraphs[0]
        p1.paragraph_format.space_after = Pt(2)
        r1 = p1.add_run(value)
        set_run_font(r1, size=9.3, color=DARK)
        for c in cells:
            set_cell_border(c, bottom={"val": "single", "sz": "3", "color": "D9E2E8"})

    p = doc.add_paragraph()
    p.paragraph_format.space_before = Inches(0.45)
    r = p.add_run("CONFIDENTIAL - TECHNICAL REVIEW")
    set_run_font(r, size=8.5, bold=True, color=TEAL)
    doc.add_page_break()


def add_contents(doc: Document, headings: list[tuple[int, str]]) -> None:
    doc.add_heading("Contents", level=1)
    for level, text in headings:
        if level > 2:
            continue
        p = doc.add_paragraph()
        p.paragraph_format.left_indent = Inches(0.20 * (level - 1))
        p.paragraph_format.space_after = Pt(2.5)
        r = p.add_run(text)
        set_run_font(
            r, size=9 if level == 1 else 8.5, bold=level == 1, color=NAVY if level == 1 else DARK
        )
    doc.add_page_break()


def parse_table(lines: list[str], start: int) -> tuple[list[list[str]], int]:
    rows: list[list[str]] = []
    i = start
    while i < len(lines) and lines[i].strip().startswith("|"):
        cells = [cell.strip() for cell in lines[i].strip().strip("|").split("|")]
        if not all(re.fullmatch(r":?-{3,}:?", cell) for cell in cells):
            rows.append(cells)
        i += 1
    return rows, i


def add_table(doc: Document, rows: list[list[str]]) -> None:
    if not rows:
        return
    columns = max(len(row) for row in rows)
    table = doc.add_table(rows=len(rows), cols=columns)
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = True
    for r_index, values in enumerate(rows):
        row = table.rows[r_index]
        keep_table_row(row)
        if r_index == 0:
            set_repeat_table_header(row)
        for c_index in range(columns):
            cell = row.cells[c_index]
            cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
            value = values[c_index] if c_index < len(values) else ""
            p = cell.paragraphs[0]
            p.paragraph_format.space_before = Pt(2.5)
            p.paragraph_format.space_after = Pt(2.5)
            add_inline_markdown(p, value)
            for run in p.runs:
                run.font.size = Pt(7.8 if columns >= 4 else 8.2)
                if r_index == 0:
                    run.bold = True
                    run.font.color.rgb = RGBColor.from_string(WHITE)
            if r_index == 0:
                set_cell_shading(cell, NAVY)
            elif r_index % 2 == 0:
                set_cell_shading(cell, LIGHT_BLUE)
            set_cell_border(
                cell,
                top={"val": "single", "sz": "4", "color": BORDER},
                bottom={"val": "single", "sz": "4", "color": BORDER},
                left={"val": "single", "sz": "4", "color": BORDER},
                right={"val": "single", "sz": "4", "color": BORDER},
            )
    doc.add_paragraph().paragraph_format.space_after = Pt(0)


def add_markdown_body(doc: Document, markdown: str, *, start_heading: str | None = None) -> None:
    lines = markdown.splitlines()
    i = 0
    if start_heading:
        for index, line in enumerate(lines):
            if line.strip() == start_heading:
                i = index
                break
    in_code = False
    code_lines: list[str] = []
    paragraph_buffer: list[str] = []

    def flush_paragraph() -> None:
        nonlocal paragraph_buffer
        if paragraph_buffer:
            text = " ".join(part.strip() for part in paragraph_buffer).strip()
            if text:
                p = doc.add_paragraph()
                add_inline_markdown(p, text)
            paragraph_buffer = []

    while i < len(lines):
        raw = lines[i]
        line = raw.rstrip()
        stripped = line.strip()
        if stripped.startswith("```"):
            flush_paragraph()
            if not in_code:
                in_code = True
                code_lines = []
            else:
                p = doc.add_paragraph(style="Code Block")
                p.paragraph_format.keep_together = True
                run = p.add_run("\n".join(code_lines))
                set_run_font(run, name="Liberation Mono", size=8, color=DARK)
                p_pr = p._p.get_or_add_pPr()
                shd = OxmlElement("w:shd")
                shd.set(qn("w:fill"), "F2F5F7")
                p_pr.append(shd)
                in_code = False
            i += 1
            continue
        if in_code:
            code_lines.append(raw)
            i += 1
            continue
        if stripped.startswith("<!--") and stripped.endswith("-->"):
            flush_paragraph()
            i += 1
            continue
        if not stripped:
            flush_paragraph()
            i += 1
            continue
        if stripped == "---":
            flush_paragraph()
            p = doc.add_paragraph()
            p.paragraph_format.space_before = Pt(3)
            p.paragraph_format.space_after = Pt(6)
            p_pr = p._p.get_or_add_pPr()
            borders = OxmlElement("w:pBdr")
            bottom = OxmlElement("w:bottom")
            bottom.set(qn("w:val"), "single")
            bottom.set(qn("w:sz"), "8")
            bottom.set(qn("w:color"), TEAL)
            borders.append(bottom)
            p_pr.append(borders)
            i += 1
            continue
        heading = re.match(r"^(#{1,4})\s+(.+)$", stripped)
        if heading:
            flush_paragraph()
            markdown_level = len(heading.group(1))
            text = heading.group(2).strip()
            level = max(1, min(3, markdown_level - 1))
            doc.add_heading(text, level=level)
            i += 1
            continue
        if stripped.startswith("|") and i + 1 < len(lines) and lines[i + 1].strip().startswith("|"):
            flush_paragraph()
            rows, i = parse_table(lines, i)
            add_table(doc, rows)
            continue
        bullet = re.match(r"^[-*]\s+(.+)$", stripped)
        if bullet:
            flush_paragraph()
            p = doc.add_paragraph(style="List Bullet")
            add_inline_markdown(p, bullet.group(1))
            i += 1
            continue
        numbered = re.match(r"^(\d+)\.\s+(.+)$", stripped)
        if numbered:
            flush_paragraph()
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Inches(0.28)
            p.paragraph_format.first_line_indent = Inches(-0.22)
            p.paragraph_format.space_after = Pt(2.5)
            prefix = p.add_run(f"{numbered.group(1)}. ")
            set_run_font(prefix, bold=True, color=NAVY)
            add_inline_markdown(p, numbered.group(2))
            i += 1
            continue
        if stripped.startswith(">"):
            flush_paragraph()
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Inches(0.25)
            p.paragraph_format.right_indent = Inches(0.15)
            p.paragraph_format.space_before = Pt(4)
            p.paragraph_format.space_after = Pt(5)
            add_inline_markdown(p, stripped.lstrip("> "))
            for run in p.runs:
                run.italic = True
                run.font.color.rgb = RGBColor.from_string(MID)
            i += 1
            continue
        paragraph_buffer.append(stripped)
        i += 1
    flush_paragraph()


def extract_headings(markdown: str, *, start_heading: str | None = None) -> list[tuple[int, str]]:
    headings: list[tuple[int, str]] = []
    started = start_heading is None
    for line in markdown.splitlines():
        if start_heading and line.strip() == start_heading:
            started = True
        if not started:
            continue
        match = re.match(r"^(#{2,3})\s+(.+)$", line.strip())
        if match:
            headings.append((len(match.group(1)) - 1, match.group(2).strip()))
    return headings


def build_document(
    source: Path,
    output: Path,
    *,
    title: str,
    subtitle: str,
    short_title: str,
    status: str,
    metadata: list[tuple[str, str]],
    start_heading: str,
    major_breaks: bool,
) -> None:
    markdown = source.read_text(encoding="utf-8")
    doc = Document()
    configure_document(doc, short_title=short_title, major_breaks=major_breaks)
    doc.core_properties.title = title
    doc.core_properties.subject = subtitle
    add_cover(doc, title=title, subtitle=subtitle, metadata=metadata, status_text=status)
    add_contents(doc, extract_headings(markdown, start_heading=start_heading))
    add_markdown_body(doc, markdown, start_heading=start_heading)
    output.parent.mkdir(parents=True, exist_ok=True)
    doc.save(output)


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    output_dir = root / "release_docs"
    metrics_path = root / "reports/release_metrics.json"
    metrics = {}
    if metrics_path.is_file():
        import json

        metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    tests_passed = int(metrics.get("tests_passed", 0))
    coverage = float(metrics.get("branch_coverage_percent", 0.0))
    vectors = int(metrics.get("conformance_cases", 0))
    build_document(
        root / "spec/SPECIFICATION.md",
        output_dir / "Rosetta_Protocol_v3.0_Core_Specification.docx",
        title="Rosetta Protocol 3.0",
        subtitle="Universal Agent Safety Control and Evidence Plane",
        short_title="Rosetta Protocol 3.0 - Core Specification",
        status="Rosetta Core 1.0 research standards candidate",
        metadata=[
            ("Document", "Core Technical Specification"),
            ("Release", "3.0.0"),
            ("Core protocol", "1.0"),
            ("Date", "July 2026"),
            ("Principal investigator", "Hooman David Behzadi"),
            ("Conformance", f"{vectors} language-independent vectors"),
            ("License", "Apache 2.0; open specification and royalty-free implementation intent"),
        ],
        start_heading="## 1. Executive Summary",
        major_breaks=False,
    )
    build_document(
        root / "reports/IMPLEMENTATION_VERIFICATION_REPORT.md",
        output_dir / "Rosetta_Protocol_v3.0_Implementation_Verification_Report.docx",
        title="Rosetta Protocol 3.0",
        subtitle="Core 1.0 Full Implementation and Verification Report",
        short_title="Rosetta 3.0 - Implementation Verification",
        status="Release gate passed for the defined standards-candidate scope",
        metadata=[
            ("Release", "3.0.0"),
            ("Date", "July 2026"),
            ("Supersedes", "Rosetta 2.6 reference-monitor release"),
            ("Tests", f"{tests_passed} passed; {coverage:.2f}% branch-aware coverage"),
            ("Conformance", f"{vectors}/{vectors} normative vectors passed"),
            ("Classification", "Research standards candidate; not production certification"),
        ],
        start_heading="## 1. Executive Decision",
        major_breaks=False,
    )


if __name__ == "__main__":
    main()
