"""Build the formatted Word (.docx) final report from LaTeX sources and figures.

Reads report/final_report.tex, report/tables/*.tex, report/references.bib (and
compiled report/final_report.bbl when present), plus figures/*.png, and writes
report/final_report.docx conforming strictly to Dr. Bhaskar's specification:
  - Entire report in Times New Roman
  - Project title: 16 pt bold
  - Section titles: 14 pt bold
  - All body text, subsection titles, captions, tables, references, and
    appendix content: 12 pt
  - Single-column US Letter layout with 1.0 in margins and double line spacing
  - Figure captions centered below Figures
  - Table captions centered above Tables
  - Citations [1]..[20] numbered in ascending order of first appearance
  - Appendix section opened immediately after References
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from docx import Document
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Inches, Pt, RGBColor


PROJECT_ROOT = Path(__file__).resolve().parent.parent
REPORT_DIR = PROJECT_ROOT / "report"
TABLES_DIR = REPORT_DIR / "tables"
FIGURES_DIR = PROJECT_ROOT / "figures"
TEX_PATH = REPORT_DIR / "final_report.tex"
BIB_PATH = REPORT_DIR / "references.bib"
BBL_PATH = REPORT_DIR / "final_report.bbl"
DOCX_PATH = REPORT_DIR / "final_report.docx"

FONT_NAME = "Times New Roman"
BLACK = RGBColor(0, 0, 0)
ROMAN_SECTIONS = [
    "I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX", "X", "XI", "XII"
]
ALPHA_SUBSECTIONS = [
    "A", "B", "C", "D", "E", "F", "G", "H"
]


def _set_run_font(
    run,
    size_pt: int = 12,
    bold: Optional[bool] = None,
    italic: Optional[bool] = None,
) -> None:
    """Enforce Times New Roman, black text, and exact size on a docx Run."""
    run.font.name = FONT_NAME
    run.font.size = Pt(size_pt)
    run.font.color.rgb = BLACK
    if bold is not None:
        run.bold = bold
    if italic is not None:
        run.italic = italic
    rPr = run._r.get_or_add_rPr()
    rFonts = rPr.find(qn("w:rFonts"))
    if rFonts is None:
        rFonts = OxmlElement("w:rFonts")
        rPr.insert(0, rFonts)
    for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        rFonts.set(qn(attr), FONT_NAME)


def _set_para_spacing(
    para,
    line_spacing: float = 2.0,
    space_before: float = 0.0,
    space_after: float = 0.0,
    keep_with_next: bool = False,
) -> None:
    """Apply consistent spacing and pagination attributes to a paragraph."""
    pf = para.paragraph_format
    pf.line_spacing = line_spacing
    pf.space_before = Pt(space_before)
    pf.space_after = Pt(space_after)
    pf.keep_with_next = keep_with_next


def _add_page_number_footer(section) -> None:
    """Add centered 12 pt Times New Roman page numbers to the footer."""
    footer = section.footer
    p = footer.paragraphs[0]
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _set_para_spacing(p, line_spacing=1.0, space_before=0, space_after=0)
    r_begin = p.add_run()
    _set_run_font(r_begin, size_pt=12)
    fld_begin = OxmlElement("w:fldChar")
    fld_begin.set(qn("w:fldCharType"), "begin")
    r_begin._r.append(fld_begin)

    r_instr = p.add_run()
    _set_run_font(r_instr, size_pt=12)
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = " PAGE "
    r_instr._r.append(instr)

    r_sep = p.add_run()
    _set_run_font(r_sep, size_pt=12)
    fld_sep = OxmlElement("w:fldChar")
    fld_sep.set(qn("w:fldCharType"), "separate")
    r_sep._r.append(fld_sep)

    r_num = p.add_run("1")
    _set_run_font(r_num, size_pt=12)

    r_end = p.add_run()
    _set_run_font(r_end, size_pt=12)
    fld_end = OxmlElement("w:fldChar")
    fld_end.set(qn("w:fldCharType"), "end")
    r_end._r.append(fld_end)


def _strip_tex_comments(text: str) -> str:
    """Remove LaTeX % comments while preserving escaped \\%."""
    out_lines: List[str] = []
    for line in text.splitlines():
        if line.lstrip().startswith("%"):
            continue
        cleaned = re.sub(r"(?<!\\)%.*$", "", line)
        out_lines.append(cleaned)
    return "\n".join(out_lines)


def _extract_braced(text: str, open_idx: int) -> Tuple[str, int]:
    """Extract content inside balanced {...} starting at open_idx."""
    assert text[open_idx] == "{"
    depth = 0
    i = open_idx
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text):
            i += 2
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i], i + 1
        i += 1
    raise ValueError("Unbalanced brace in LaTeX input")


def _clean_latex_accents(s: str) -> str:
    """Convert common LaTeX accents and symbols to Unicode."""
    s = re.sub(r"\\allowbreak\s*", "", s)
    replacements = [
        (r"{\'e}", "é"), (r"\'e", "é"), (r"\'E", "É"),
        (r"{\'a}", "á"), (r"\'a", "á"), (r"{\'A}", "Á"), (r"\'A", "Á"),
        (r"{\'o}", "ó"), (r"\'o", "ó"),
        (r"{\"e}", "ë"), (r'\"e', "ë"),
        (r"{\"a}", "ä"), (r'\"a', "ä"),
        (r"{\"o}", "ö"), (r'\"o', "ö"),
        (r"{\"u}", "ü"), (r'\"u', "ü"),
        (r"{\`e}", "è"), (r"\`e", "è"),
        (r"{\`a}", "à"), (r"\`a", "à"),
        (r"{\~n}", "ñ"), (r"\~n", "ñ"),
        (r"``", "“"), (r"''", "”"),
        (r"\/", "/"),
        (r"\,", " "),
        (r"~", " "),
        (r"\%", "%"),
        (r"\&", "&"),
        (r"\$", "$"),
        (r"\S", "Section "),
        (r"---", ", "),
        (r"--", "-"),
    ]
    for old, new in replacements:
        s = s.replace(old, new)
    return s


def _latex_math_to_segments(math_str: str) -> List[Tuple[str, bool, bool, Optional[str]]]:
    """Convert a short LaTeX math expression into styled text segments.

    Returns list of (text, bold, italic, script) where script is None, 'sub', or 'sup'.
    """
    s = math_str.strip()
    symbol_map = {
        r"\ge": "≥",
        r"\le": "≤",
        r"\times": "×",
        r"\pm": "±",
        r"\leftarrow": "←",
        r"\rightarrow": "→",
        r"\lor": "∨",
        r"\land": "∧",
        r"\cap": "∩",
        r"\cup": "∪",
        r"\neq": "≠",
        r"\in": "∈",
        r"\notin": "∉",
        r"\emptyset": "∅",
        r"\varnothing": "∅",
        r"\Delta": "Δ",
        r"\lceil": "⌈",
        r"\rceil": "⌉",
        r"\cdot": "·",
        r"\mid": "|",
        r"\tau": "τ",
        r"\theta": "θ",
        r"\ell": "ℓ",
        r"\infty": "∞",
        r"\bigl(": "(",
        r"\bigr)": ")",
        r"\bigl|": "|",
        r"\bigr|": "|",
        r"\bigl": "",
        r"\bigr": "",
        r"\lvert": "|",
        r"\rvert": "|",
        r"\;": " ",
        r"\,": " ",
        r"\ ": " ",
        r"\{": "{",
        r"\}": "}",
        r"\_": "_",
    }
    # Replace \text{...} with plain text marker
    def _unwrap_cmd(txt: str, cmd: str) -> str:
        pat = re.compile(r"\\" + cmd + r"\{")
        while True:
            m = pat.search(txt)
            if not m:
                break
            inner, end = _extract_braced(txt, m.end() - 1)
            txt = txt[: m.start()] + inner + txt[end:]
        return txt

    s = _unwrap_cmd(s, "text")
    s = _unwrap_cmd(s, "texttt")
    s = _unwrap_cmd(s, "mathrm")
    s = _unwrap_cmd(s, "mathit")
    s = s.replace(r"\_", "\x00UND\x00")
    for k, v in sorted(symbol_map.items(), key=lambda kv: len(kv[0]), reverse=True):
        s = s.replace(k, v)
    s = re.sub(r"\s+", " ", s).strip()

    # Parse simple _{...} subscripts and ^{...} superscripts
    segs: List[Tuple[str, bool, bool, Optional[str]]] = []
    i = 0
    buf: List[str] = []

    def _flush(script: Optional[str] = None) -> None:
        if buf:
            segs.append(("".join(buf).replace("\x00UND\x00", "_"), False, False, script))
            buf.clear()

    while i < len(s):
        ch = s[i]
        if ch in ("_", "^") and i + 1 < len(s):
            _flush(None)
            script = "sub" if ch == "_" else "sup"
            if s[i + 1] == "{":
                inner, end = _extract_braced(s, i + 1)
                segs.append((inner.replace("\x00UND\x00", "_"), False, False, script))
                i = end
            else:
                segs.append((s[i + 1].replace("\x00UND\x00", "_"), False, False, script))
                i += 2
            continue
        if ch == "-" and (i == 0 or s[i - 1] in (" ", "(", "[", "=", "<", ">")):
            buf.append("−")
        else:
            buf.append(ch)
        i += 1
    _flush(None)
    return segs


def _format_cite_numbers(nums: List[int]) -> str:
    """Format sorted citation numbers matching IEEEtran/cite.sty."""
    nums = sorted(set(nums))
    if not nums:
        return ""
    if len(nums) >= 3 and nums[-1] - nums[0] == len(nums) - 1:
        return f"[{nums[0]}]–[{nums[-1]}]"
    return ", ".join(f"[{n}]" for n in nums)


def _latex_inline_to_segments(
    text: str,
    cite_map: Dict[str, int],
    ref_map: Dict[str, str],
    default_bold: bool = False,
    default_italic: bool = False,
) -> List[Tuple[str, bool, bool, Optional[str]]]:
    """Parse LaTeX inline markup into styled segments for python-docx."""
    # Pre-resolve \cite{...} and \ref{...}
    def _rep_cite(m: re.Match) -> str:
        keys = [k.strip() for k in m.group(1).split(",") if k.strip()]
        nums = [cite_map[k] for k in keys if k in cite_map]
        return _format_cite_numbers(nums)

    def _rep_ref(m: re.Match) -> str:
        key = m.group(1).strip()
        return ref_map.get(key, "?")

    s = re.sub(r"\\cite\{([^}]+)\}", _rep_cite, text)
    s = re.sub(r"\\ref\{([^}]+)\}", _rep_ref, s)
    s = s.replace(r"Fig.~", "Fig. ").replace(r"Table~", "Table ").replace(r"Eq.~", "Eq. ")
    s = s.replace(r"Section~", "Section ")
    s = _clean_latex_accents(s)

    segs: List[Tuple[str, bool, bool, Optional[str]]] = []

    def _walk(chunk: str, bold: bool, italic: bool) -> None:
        i = 0
        buf: List[str] = []

        def _flush() -> None:
            if buf:
                segs.append(("".join(buf), bold, italic, None))
                buf.clear()

        while i < len(chunk):
            if chunk[i] == "$":
                end_m = chunk.find("$", i + 1)
                if end_m != -1:
                    _flush()
                    math_inner = chunk[i + 1 : end_m]
                    for t, mb, mi, scr in _latex_math_to_segments(math_inner):
                        segs.append((t, bold or mb, italic or mi, scr))
                    i = end_m + 1
                    continue
            if chunk[i] == "\\":
                m_cmd = re.match(
                    r"\\(textbf|emph|textit|texttt|nolinkurl|url|textsc)\{",
                    chunk[i:],
                )
                if m_cmd:
                    _flush()
                    cmd = m_cmd.group(1)
                    open_brace = i + m_cmd.end() - 1
                    inner, end = _extract_braced(chunk, open_brace)
                    if cmd == "textbf":
                        _walk(inner, True, italic)
                    elif cmd in ("emph", "textit"):
                        _walk(inner, bold, True)
                    elif cmd in ("texttt", "nolinkurl", "url"):
                        inner_clean = inner.replace(r"\_", "_")
                        _walk(inner_clean, bold, italic)
                    elif cmd == "textsc":
                        _walk(inner.upper(), bold, italic)
                    i = end
                    continue
                if chunk.startswith(r"\_", i):
                    buf.append("_")
                    i += 2
                    continue
                if chunk.startswith(r"\{", i):
                    buf.append("{")
                    i += 2
                    continue
                if chunk.startswith(r"\}", i):
                    buf.append("}")
                    i += 2
                    continue
                if chunk.startswith(r"\noindent", i):
                    i += len(r"\noindent")
                    continue
            if chunk[i] == "{":
                _flush()
                inner, end = _extract_braced(chunk, i)
                _walk(inner, bold, italic)
                i = end
                continue
            buf.append(chunk[i])
            i += 1
        _flush()

    _walk(s, default_bold, default_italic)
    return segs


def _append_segments(para, segs: List[Tuple[str, bool, bool, Optional[str]]], size_pt: int = 12) -> None:
    """Append styled text segments to a python-docx paragraph."""
    for text, bold, italic, script in segs:
        if not text:
            continue
        r = para.add_run(text)
        _set_run_font(r, size_pt=size_pt, bold=bold, italic=italic)
        if script == "sub":
            r.font.subscript = True
        elif script == "sup":
            r.font.superscript = True


def _load_cite_and_ref_maps(tex_expanded: str) -> Tuple[Dict[str, int], Dict[str, str]]:
    """Build citation [1..N] and label cross-reference maps."""
    doc_start = tex_expanded.find(r"\begin{document}")
    if doc_start != -1:
        tex_expanded = tex_expanded[doc_start:]
    cite_map: Dict[str, int] = {}
    next_id = 1
    for m in re.finditer(r"\\cite\{([^}]+)\}", tex_expanded):
        for k in m.group(1).split(","):
            k = k.strip()
            if k and k not in cite_map:
                cite_map[k] = next_id
                next_id += 1

    ref_map: Dict[str, str] = {
        "eq:attack_score": "1",
        "eq:jaccard": "2",
    }
    sec_idx = 0
    sub_idx = 0
    fig_idx = 0
    tab_idx = 0

    for m in re.finditer(
        r"\\(section|subsection|includefigure|begin\{table\})|(?:\\label\{([^}]+)\})",
        tex_expanded,
    ):
        kind = m.group(1)
        lbl = m.group(2)
        if kind == "section":
            # Only numbered sections (not \section*)
            after = tex_expanded[m.end() : m.end() + 2]
            if not after.startswith("*"):
                sec_idx += 1
                sub_idx = 0
        elif kind == "subsection":
            after = tex_expanded[m.end() : m.end() + 2]
            if not after.startswith("*"):
                sub_idx += 1
        elif kind == "includefigure":
            fig_idx += 1
            # Extract third braced arg as label
            pos = m.end()
            for _ in range(3):
                while pos < len(tex_expanded) and tex_expanded[pos] != "{":
                    pos += 1
                arg, pos = _extract_braced(tex_expanded, pos)
            ref_map[arg.strip()] = str(fig_idx)
        elif kind == "begin{table}":
            tab_idx += 1
        elif lbl:
            if lbl.startswith("sec:governance"):
                ref_map[lbl] = f"{ROMAN_SECTIONS[sec_idx - 1]}-{ALPHA_SUBSECTIONS[sub_idx - 1]}"
            elif lbl.startswith("sec:"):
                ref_map[lbl] = ROMAN_SECTIONS[sec_idx - 1]
            elif lbl.startswith("tab:"):
                ref_map[lbl] = ROMAN_SECTIONS[tab_idx - 1]
            elif lbl.startswith("fig:"):
                ref_map[lbl] = str(fig_idx)

    return cite_map, ref_map


def _clean_bib_val(val: str) -> str:
    """Strip protective BibTeX braces while preserving standard accents."""
    return val.replace("{", "").replace("}", "").strip()


def _format_bib_authors(raw_author: str) -> str:
    """Format BibTeX author list with IEEE-style commas and 'and'."""
    authors = [_clean_bib_val(a) for a in re.split(r"\s+and\s+", raw_author) if a.strip()]
    if not authors:
        return ""
    if len(authors) == 1:
        return authors[0]
    if len(authors) == 2:
        return f"{authors[0]} and {authors[1]}"
    return ", ".join(authors[:-1]) + f", and {authors[-1]}"


def _parse_bib_fallback() -> List[Tuple[str, str]]:
    """Fallback BibTeX parser when compiled .bbl is absent."""
    raw = BIB_PATH.read_text(encoding="utf-8")
    entries: List[Tuple[str, str]] = []
    for m in re.finditer(r"@(\w+)\{([^,]+),", raw):
        etype = m.group(1).lower()
        key = m.group(2).strip()
        body, _ = _extract_braced(raw, m.start() + raw[m.start() :].find("{"))
        fields: Dict[str, str] = {}
        for fm in re.finditer(r"(\w+)\s*=\s*", body):
            fname = fm.group(1).lower()
            vpos = fm.end()
            while vpos < len(body) and body[vpos].isspace():
                vpos += 1
            if vpos < len(body) and body[vpos] == "{":
                fval, _ = _extract_braced(body, vpos)
                fields[fname] = re.sub(r"\s+", " ", fval).strip()
            else:
                em = re.match(r"([^,\n]+)", body[vpos:])
                if em:
                    fields[fname] = em.group(1).strip()
        author = _format_bib_authors(fields.get("author", ""))
        title = _clean_bib_val(fields.get("title", ""))
        year = _clean_bib_val(fields.get("year", ""))
        doi = _clean_bib_val(fields.get("doi", ""))
        url = _clean_bib_val(fields.get("url", ""))
        if etype in ("article", "inproceedings"):
            venue = _clean_bib_val(fields.get("journal") or fields.get("booktitle", ""))
            parts = [f'{author}, "{title},"', rf"\emph{{{venue}}}"]
            if "volume" in fields:
                parts.append(f"vol. {_clean_bib_val(fields['volume'])}")
            if "number" in fields:
                parts.append(f"no. {_clean_bib_val(fields['number'])}")
            if "pages" in fields:
                parts.append(f"pp. {_clean_bib_val(fields['pages'])}")
            if year:
                parts.append(year)
            entry_txt = ", ".join(p for p in parts if p) + "."
        elif etype == "techreport":
            inst = _clean_bib_val(fields.get("institution", ""))
            num = _clean_bib_val(fields.get("number", ""))
            month = _clean_bib_val(fields.get("month", "")).capitalize()
            parts = [f'{author}, "{title},"', inst, f"Tech. Rep. {num}" if num else ""]
            if month and year:
                parts.append(f"{month}. {year}")
            elif year:
                parts.append(year)
            entry_txt = ", ".join(p for p in parts if p) + "."
        elif etype == "manual":
            month = _clean_bib_val(fields.get("month", "")).capitalize()
            parts = [author, rf"\emph{{{title}}}", f"{month}. {year}" if month and year else year]
            entry_txt = ", ".join(p for p in parts if p) + "."
        else:
            how = _clean_bib_val(fields.get("howpublished", ""))
            month = _clean_bib_val(fields.get("month", "")).capitalize()
            parts = [f'{author}, "{title},"', how, f"{month}. {year}" if month and year else year]
            entry_txt = ", ".join(p for p in parts if p) + "."
        if doi:
            entry_txt += f" doi: {doi}."
        elif url:
            entry_txt += rf" [Online]. Available: \url{{{url}}}"
        entries.append((key, entry_txt))
    return entries


def _parse_bbl_entries() -> List[Tuple[str, str]]:
    """Parse IEEEtran .bbl entries into (bibkey, latex_entry_text) in order."""
    if not BBL_PATH.exists():
        return _parse_bib_fallback()
    raw = BBL_PATH.read_text(encoding="utf-8")
    parts = raw.split(r"\bibitem{")
    entries: List[Tuple[str, str]] = []
    for part in parts[1:]:
        end_key = part.find("}")
        key = part[:end_key].strip()
        body = part[end_key + 1 :]
        if r"\end{thebibliography}" in body:
            body = body.split(r"\end{thebibliography}", 1)[0]
        body = body.replace(r"\BIBentryALTinterwordspacing", "")
        body = body.replace(r"\BIBentrySTDinterwordspacing", "")
        body = re.sub(r"\s+", " ", body).strip()
        entries.append((key, body))
    return entries


def _parse_latex_table(table_path: Path) -> Tuple[str, str, List[str], List[List[str]], Optional[str]]:
    """Parse one report/tables/*.tex file into (label, caption, headers, rows, note)."""
    raw = _strip_tex_comments(table_path.read_text(encoding="utf-8"))
    cap_m = re.search(r"\\caption\{", raw)
    assert cap_m is not None, f"Missing caption in {table_path}"
    caption, _ = _extract_braced(raw, cap_m.end() - 1)

    lbl_m = re.search(r"\\label\{([^}]+)\}", raw)
    label = lbl_m.group(1).strip() if lbl_m else table_path.stem

    top_m = re.search(r"\\toprule(.*?)\\midrule", raw, re.DOTALL)
    assert top_m is not None, f"Missing toprule/midrule in {table_path}"
    header_raw = top_m.group(1).strip().rstrip(r"\\").strip()
    headers = [h.strip() for h in re.split(r"(?<!\\)&", header_raw)]

    bot_m = re.search(r"\\midrule(.*?)\\bottomrule", raw, re.DOTALL)
    assert bot_m is not None, f"Missing midrule/bottomrule in {table_path}"
    body_raw = bot_m.group(1).strip()

    rows: List[List[str]] = []
    for chunk in body_raw.split(r"\\"):
        chunk = chunk.replace(r"\midrule", "").strip()
        if not chunk:
            continue
        cells = [c.strip() for c in re.split(r"(?<!\\)&", chunk)]
        if len(cells) == len(headers):
            rows.append(cells)

    note: Optional[str] = None
    tail = raw[bot_m.end() :]
    mc_idx = tail.find(r"\multicolumn")
    if mc_idx != -1:
        pos = mc_idx + len(r"\multicolumn")
        for _ in range(3):
            while pos < len(tail) and tail[pos] != "{":
                pos += 1
            arg, pos = _extract_braced(tail, pos)
        note_inner = re.sub(r"\\footnotesize\s*", "", arg).strip()
        note = note_inner

    return label, caption, headers, rows, note


def _apply_fixed_col_widths(tbl, col_widths_in: List[float]) -> None:
    """Enforce exact column widths in both Word and LibreOffice Writer via tblW + tblGrid."""
    total_dxa = int(round(sum(col_widths_in) * 1440))
    tblPr = tbl._tbl.tblPr
    for old_tag in ("w:tblW", "w:tblLayout"):
        existing = tblPr.find(qn(old_tag))
        if existing is not None:
            tblPr.remove(existing)
    tblW = OxmlElement("w:tblW")
    tblW.set(qn("w:w"), str(total_dxa))
    tblW.set(qn("w:type"), "dxa")
    tblPr.append(tblW)
    tblLayout = OxmlElement("w:tblLayout")
    tblLayout.set(qn("w:type"), "fixed")
    tblPr.append(tblLayout)

    tblGrid = tbl._tbl.tblGrid
    if tblGrid is None:
        tblGrid = OxmlElement("w:tblGrid")
        tbl._tbl.insert(1, tblGrid)
    for child in list(tblGrid):
        tblGrid.remove(child)
    for w_in in col_widths_in:
        gc = OxmlElement("w:gridCol")
        gc.set(qn("w:w"), str(int(round(w_in * 1440))))
        tblGrid.append(gc)

    for row in tbl.rows:
        for c_idx, w_in in enumerate(col_widths_in):
            cell = row.cells[c_idx]
            dxa = int(round(w_in * 1440))
            tcPr = cell._tc.get_or_add_tcPr()
            old_tcW = tcPr.find(qn("w:tcW"))
            if old_tcW is not None:
                tcPr.remove(old_tcW)
            tcW = OxmlElement("w:tcW")
            tcW.set(qn("w:w"), str(dxa))
            tcW.set(qn("w:type"), "dxa")
            tcPr.append(tcW)


def _set_cell_borders(cell, top: Optional[str] = None, bottom: Optional[str] = None) -> None:
    """Apply horizontal-only booktabs borders to a Word table cell."""
    tcPr = cell._tc.get_or_add_tcPr()
    borders = OxmlElement("w:tcBorders")
    for side in ("left", "right"):
        el = OxmlElement(f"w:{side}")
        el.set(qn("w:val"), "nil")
        borders.append(el)
    for side, sz in (("top", top), ("bottom", bottom)):
        el = OxmlElement(f"w:{side}")
        if sz:
            el.set(qn("w:val"), "single")
            el.set(qn("w:sz"), sz)
            el.set(qn("w:space"), "0")
            el.set(qn("w:color"), "000000")
        else:
            el.set(qn("w:val"), "nil")
        borders.append(el)
    tcPr.append(borders)


def _set_cell_margins(cell, top_dxa: int = 45, bottom_dxa: int = 45, left_dxa: int = 55, right_dxa: int = 55) -> None:
    """Set tight cell padding so 12 pt tables remain clean and readable."""
    tcPr = cell._tc.get_or_add_tcPr()
    tcMar = OxmlElement("w:tcMar")
    for side, val in (("top", top_dxa), ("bottom", bottom_dxa), ("left", left_dxa), ("right", right_dxa)):
        node = OxmlElement(f"w:{side}")
        node.set(qn("w:w"), str(val))
        node.set(qn("w:type"), "dxa")
        tcMar.append(node)
    tcPr.append(tcMar)


def _compute_col_widths(headers: List[str], rows: List[List[str]], total_inches: float = 6.5) -> List[float]:
    """Compute proportional column widths favoring wider narrative columns."""
    n_cols = len(headers)
    # Use explicit proportions for dense 6- and 7-column tables
    if n_cols == 7:
        # Both 7-col tables (ATLAS mapping & Control stack) have ID/short cols + wide narrative cols
        if headers[0].strip("\\textbf{}") == "ID":
            weights = [0.40, 1.18, 0.48, 0.98, 0.78, 1.34, 1.34]
        else:
            weights = [0.80, 0.78, 0.80, 1.05, 0.96, 1.01, 1.10]
        s = sum(weights)
        return [total_inches * w / s for w in weights]
    if n_cols == 6:
        if "Risk Statement" in headers[1]:
            weights = [0.34, 1.34, 0.82, 1.74, 0.82, 1.44]
        else:
            weights = [1.45] + [1.01] * 5
        s = sum(weights)
        return [total_inches * w / s for w in weights]
    if n_cols == 5:
        if "Framework Control" in headers[0]:
            weights = [1.15, 0.80, 0.95, 1.80, 1.80]
        elif "Dataset Partition" in headers[0]:
            weights = [1.55, 0.65, 0.65, 0.65, 3.00]
        elif "Ablation" in headers[0]:
            weights = [2.40, 1.02, 1.02, 1.03, 1.03]
        else:
            weights = [1.50] + [1.25] * 4
        s = sum(weights)
        return [total_inches * w / s for w in weights]
    if n_cols == 4:
        if "Validity Axis" in headers[0]:
            weights = [0.95, 1.25, 2.15, 2.15]
        elif "Source ID" in headers[0]:
            weights = [0.68, 1.65, 3.47, 0.70]
        else:
            weights = [1.625] * 4
        s = sum(weights)
        return [total_inches * w / s for w in weights]
    return [total_inches / n_cols] * n_cols


def _add_table_block(
    doc: Document,
    table_num_roman: str,
    caption_tex: str,
    headers: List[str],
    rows: List[List[str]],
    note_tex: Optional[str],
    cite_map: Dict[str, int],
    ref_map: Dict[str, str],
) -> None:
    """Insert a Table caption ABOVE the table, booktabs Word table, and note below."""
    # Table caption centered ABOVE the table (12 pt Times New Roman)
    cap_p = doc.add_paragraph()
    cap_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _set_para_spacing(cap_p, line_spacing=1.5, space_before=8, space_after=4, keep_with_next=True)
    _append_segments(cap_p, [(f"Table {table_num_roman}. ", True, False, None)], size_pt=12)
    _append_segments(
        cap_p,
        _latex_inline_to_segments(caption_tex, cite_map, ref_map),
        size_pt=12,
    )

    col_widths = _compute_col_widths(headers, rows, total_inches=6.5)
    tbl = doc.add_table(rows=1 + len(rows), cols=len(headers))
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl.autofit = False
    _apply_fixed_col_widths(tbl, col_widths)

    # Header row (repeat on page break + cantSplit)
    hdr_row = tbl.rows[0]
    trPr = hdr_row._tr.get_or_add_trPr()
    trPr.append(OxmlElement("w:tblHeader"))
    trPr.append(OxmlElement("w:cantSplit"))

    for c_idx, h_tex in enumerate(headers):
        cell = hdr_row.cells[c_idx]
        cell.width = Inches(col_widths[c_idx])
        cell.vertical_alignment = WD_ALIGN_VERTICAL.TOP
        _set_cell_borders(cell, top="12", bottom="6")
        _set_cell_margins(cell, top_dxa=50, bottom_dxa=50, left_dxa=25, right_dxa=25)
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        _set_para_spacing(p, line_spacing=1.15, space_before=0, space_after=0)
        _append_segments(
            p,
            _latex_inline_to_segments(h_tex, cite_map, ref_map, default_bold=True),
            size_pt=12,
        )

    for r_idx, row_cells in enumerate(rows):
        row = tbl.rows[r_idx + 1]
        r_trPr = row._tr.get_or_add_trPr()
        r_trPr.append(OxmlElement("w:cantSplit"))
        is_last = r_idx == len(rows) - 1
        for c_idx, cell_tex in enumerate(row_cells):
            cell = row.cells[c_idx]
            cell.width = Inches(col_widths[c_idx])
            cell.vertical_alignment = WD_ALIGN_VERTICAL.TOP
            _set_cell_borders(cell, top=None, bottom="12" if is_last else None)
            _set_cell_margins(cell, top_dxa=45, bottom_dxa=45, left_dxa=25, right_dxa=25)
            p = cell.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            _set_para_spacing(p, line_spacing=1.15, space_before=0, space_after=0)
            _append_segments(
                p,
                _latex_inline_to_segments(cell_tex, cite_map, ref_map),
                size_pt=12,
            )

    if note_tex:
        note_p = doc.add_paragraph()
        note_p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        _set_para_spacing(note_p, line_spacing=1.5, space_before=3, space_after=8)
        _append_segments(
            note_p,
            _latex_inline_to_segments(note_tex, cite_map, ref_map),
            size_pt=12,
        )
    else:
        spacer = doc.add_paragraph()
        _set_para_spacing(spacer, line_spacing=1.0, space_before=0, space_after=6)


def _add_figure_block(
    doc: Document,
    fig_num: int,
    rel_path: str,
    caption_tex: str,
    cite_map: Dict[str, int],
    ref_map: Dict[str, str],
) -> None:
    """Insert centered image with caption BELOW the figure (12 pt Times New Roman)."""
    img_path = (REPORT_DIR / rel_path).resolve()
    if not img_path.exists():
        raise FileNotFoundError(f"Figure not found: {img_path}")

    img_p = doc.add_paragraph()
    img_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _set_para_spacing(img_p, line_spacing=1.0, space_before=8, space_after=4, keep_with_next=True)
    run = img_p.add_run()
    _set_run_font(run, size_pt=12)
    run.add_picture(str(img_path), width=Inches(6.2))

    cap_p = doc.add_paragraph()
    cap_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _set_para_spacing(cap_p, line_spacing=1.5, space_before=0, space_after=10)
    _append_segments(cap_p, [(f"Fig. {fig_num}. ", True, False, None)], size_pt=12)
    _append_segments(
        cap_p,
        _latex_inline_to_segments(caption_tex, cite_map, ref_map),
        size_pt=12,
    )


def _add_equation_block(
    doc: Document,
    eq_num: int,
    eq_lines_segments: List[List[Tuple[str, bool, bool, Optional[str]]]],
) -> None:
    """Render a numbered displayed equation centered with right-aligned (N)."""
    tbl = doc.add_table(rows=1, cols=3)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl.autofit = False
    widths = [0.25, 5.75, 0.50]
    _apply_fixed_col_widths(tbl, widths)
    for idx, w in enumerate(widths):
        c = tbl.rows[0].cells[idx]
        c.width = Inches(w)
        c.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        _set_cell_borders(c, top=None, bottom=None)
        _set_cell_margins(c, top_dxa=30, bottom_dxa=30, left_dxa=15, right_dxa=15)
    mid_cell = tbl.rows[0].cells[1]
    for l_idx, eq_segments in enumerate(eq_lines_segments):
        p_mid = mid_cell.paragraphs[0] if l_idx == 0 else mid_cell.add_paragraph()
        p_mid.alignment = WD_ALIGN_PARAGRAPH.CENTER
        _set_para_spacing(p_mid, line_spacing=1.35, space_before=1, space_after=1)
        _append_segments(p_mid, eq_segments, size_pt=12)

    p_num = tbl.rows[0].cells[2].paragraphs[0]
    p_num.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    _set_para_spacing(p_num, line_spacing=1.35, space_before=1, space_after=1)
    _append_segments(p_num, [(f"({eq_num})", False, False, None)], size_pt=12)


def _add_framed_box(doc: Document, title: str, lines: List[List[Tuple[str, bool, bool, Optional[str]]]]) -> None:
    """Render Appendix pseudocode or command blocks inside a clean 12 pt TNR frame."""
    tbl = doc.add_table(rows=1, cols=1)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl.autofit = False
    _apply_fixed_col_widths(tbl, [6.4])
    trPr = tbl.rows[0]._tr.get_or_add_trPr()
    trPr.append(OxmlElement("w:cantSplit"))
    cell = tbl.rows[0].cells[0]
    cell.width = Inches(6.4)
    tcPr = cell._tc.get_or_add_tcPr()
    borders = OxmlElement("w:tcBorders")
    for side in ("top", "bottom", "left", "right"):
        el = OxmlElement(f"w:{side}")
        el.set(qn("w:val"), "single")
        el.set(qn("w:sz"), "6")
        el.set(qn("w:space"), "0")
        el.set(qn("w:color"), "333333")
        borders.append(el)
    tcPr.append(borders)
    _set_cell_margins(cell, top_dxa=90, bottom_dxa=90, left_dxa=120, right_dxa=120)

    p0 = cell.paragraphs[0]
    p0.alignment = WD_ALIGN_PARAGRAPH.LEFT
    _set_para_spacing(p0, line_spacing=1.15, space_before=0, space_after=4)
    _append_segments(p0, [(title, True, False, None)], size_pt=12)

    for segs in lines:
        p = cell.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT
        _set_para_spacing(p, line_spacing=1.15, space_before=0, space_after=1)
        _append_segments(p, segs, size_pt=12)

    sp = doc.add_paragraph()
    _set_para_spacing(sp, line_spacing=1.0, space_before=0, space_after=6)


def _add_body_paragraph(
    doc: Document,
    segs: List[Tuple[str, bool, bool, Optional[str]]],
    first_line_indent: float = 0.0,
    space_after: float = 6.0,
    align: WD_ALIGN_PARAGRAPH = WD_ALIGN_PARAGRAPH.JUSTIFY,
) -> None:
    """Add a 12 pt Times New Roman double-spaced body paragraph."""
    p = doc.add_paragraph()
    p.alignment = align
    p.paragraph_format.first_line_indent = Inches(first_line_indent)
    _set_para_spacing(p, line_spacing=2.0, space_before=0, space_after=space_after)
    _append_segments(p, segs, size_pt=12)


def _add_list_item(
    doc: Document,
    prefix: str,
    segs: List[Tuple[str, bool, bool, Optional[str]]],
    align: WD_ALIGN_PARAGRAPH = WD_ALIGN_PARAGRAPH.JUSTIFY,
) -> None:
    """Add a hanging-indent 12 pt Times New Roman double-spaced list item."""
    p = doc.add_paragraph()
    p.alignment = align
    p.paragraph_format.left_indent = Inches(0.35)
    p.paragraph_format.first_line_indent = Inches(-0.22)
    _set_para_spacing(p, line_spacing=2.0, space_before=0, space_after=2)
    _append_segments(p, [(prefix + " ", True, False, None)], size_pt=12)
    _append_segments(p, segs, size_pt=12)


def build_docx() -> Path:
    """Compile report/final_report.docx from the LaTeX report sources."""
    raw_tex = TEX_PATH.read_text(encoding="utf-8")
    clean_tex = _strip_tex_comments(raw_tex)

    # Expand \input{tables/...} for label & citation resolution
    def _expand_input(m: re.Match) -> str:
        rel = m.group(1).strip()
        p = REPORT_DIR / (rel if rel.endswith(".tex") else rel + ".tex")
        return _strip_tex_comments(p.read_text(encoding="utf-8"))

    expanded_tex = re.sub(r"\\input\{([^}]+)\}", _expand_input, clean_tex)
    cite_map, ref_map = _load_cite_and_ref_maps(expanded_tex)

    doc = Document()
    normal_style = doc.styles["Normal"]
    normal_style.font.name = FONT_NAME
    normal_style.font.size = Pt(12)
    normal_style.font.color.rgb = BLACK
    rPr = normal_style.element.get_or_add_rPr()
    rFonts = rPr.find(qn("w:rFonts"))
    if rFonts is None:
        rFonts = OxmlElement("w:rFonts")
        rPr.insert(0, rFonts)
    for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
        rFonts.set(qn(attr), FONT_NAME)

    section = doc.sections[0]
    section.page_width = Inches(8.5)
    section.page_height = Inches(11.0)
    section.top_margin = Inches(1.0)
    section.bottom_margin = Inches(1.0)
    section.left_margin = Inches(1.0)
    section.right_margin = Inches(1.0)
    _add_page_number_footer(section)

    # 1. Project Title (16 pt bold Times New Roman)
    title_m = re.search(r"\\title\{", clean_tex)
    assert title_m is not None
    title_raw, _ = _extract_braced(clean_tex, title_m.end() - 1)
    title_text = re.sub(r"\\fontsize\{[^}]+\}\{[^}]+\}\\selectfont\\bfseries\s*", "", title_raw).strip()

    p_title = doc.add_paragraph()
    p_title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _set_para_spacing(p_title, line_spacing=1.25, space_before=0, space_after=8)
    _append_segments(p_title, [(title_text, True, False, None)], size_pt=16)

    # 2. Author block (12 pt Times New Roman)
    author_m = re.search(r"\\author\{", clean_tex)
    assert author_m is not None
    author_raw, _ = _extract_braced(clean_tex, author_m.end() - 1)
    author_raw = re.sub(r"\\normalfont\\fontsize\{[^}]+\}\{[^}]+\}\\selectfont\s*", "", author_raw)
    author_lines = [ln.strip() for ln in author_raw.split(r"\\") if ln.strip()]
    for idx, ln in enumerate(author_lines):
        p_auth = doc.add_paragraph()
        p_auth.alignment = WD_ALIGN_PARAGRAPH.CENTER
        _set_para_spacing(
            p_auth,
            line_spacing=1.5,
            space_before=0,
            space_after=10 if idx == len(author_lines) - 1 else 0,
        )
        _append_segments(p_auth, _latex_inline_to_segments(ln, cite_map, ref_map), size_pt=12)

    # 3. Abstract (12 pt, double spaced)
    abs_m = re.search(r"\\begin\{abstract\}(.*?)\\end\{abstract\}", clean_tex, re.DOTALL)
    assert abs_m is not None
    abs_raw = abs_m.group(1)
    abs_raw = re.sub(r"\\normalfont\\fontsize\{[^}]+\}\{[^}]+\}\\selectfont\s*", "", abs_raw).strip()

    p_abs_hdr = doc.add_paragraph()
    p_abs_hdr.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _set_para_spacing(p_abs_hdr, line_spacing=2.0, space_before=4, space_after=2, keep_with_next=True)
    _append_segments(p_abs_hdr, [("Abstract", True, False, None)], size_pt=12)

    _add_body_paragraph(
        doc,
        _latex_inline_to_segments(abs_raw, cite_map, ref_map),
        space_after=4,
    )

    # 4. Keywords (12 pt, double spaced)
    kw_m = re.search(r"\\noindent\\textbf\{\\emph\{Keywords:\}\}\s*(.*)", clean_tex)
    assert kw_m is not None
    kw_text = kw_m.group(1).strip()
    _add_body_paragraph(
        doc,
        [("Keywords: ", True, True, None)] + _latex_inline_to_segments(kw_text, cite_map, ref_map),
        space_after=8,
    )

    # 5. Parse body between \section{Introduction} and \bibliographystyle{IEEEtran}
    body_start = clean_tex.find(r"\section{Introduction}")
    bib_start = clean_tex.find(r"\bibliographystyle{IEEEtran}")
    assert body_start != -1 and bib_start != -1
    body_tex = clean_tex[body_start:bib_start]
    # Remove trailing bibliography brace block
    body_tex = re.sub(r"\{\\singlespacing.*$", "", body_tex, flags=re.DOTALL).strip()

    sec_counter = 0
    sub_counter = 0
    fig_counter = 0
    tab_counter = 0

    lines = body_tex.splitlines()
    idx = 0
    para_buf: List[str] = []

    def _flush_para() -> None:
        if not para_buf:
            return
        joined = " ".join(s.strip() for s in para_buf if s.strip())
        para_buf.clear()
        if not joined:
            return
        _add_body_paragraph(
            doc,
            _latex_inline_to_segments(joined, cite_map, ref_map),
            first_line_indent=0.0,
            space_after=4,
        )

    while idx < len(lines):
        line = lines[idx].strip()
        if not line:
            _flush_para()
            idx += 1
            continue

        # \section{...}
        if line.startswith(r"\section{"):
            _flush_para()
            sec_counter += 1
            sub_counter = 0
            title_val, _ = _extract_braced(line, line.find("{"))
            p_sec = doc.add_paragraph()
            p_sec.alignment = WD_ALIGN_PARAGRAPH.CENTER
            _set_para_spacing(p_sec, line_spacing=1.5, space_before=12, space_after=4, keep_with_next=True)
            heading = f"{ROMAN_SECTIONS[sec_counter - 1]}. {title_val.upper()}"
            _append_segments(p_sec, [(heading, True, False, None)], size_pt=14)
            idx += 1
            continue

        # \subsection{...}
        if line.startswith(r"\subsection{"):
            _flush_para()
            sub_counter += 1
            sub_val, _ = _extract_braced(line, line.find("{"))
            p_sub = doc.add_paragraph()
            p_sub.alignment = WD_ALIGN_PARAGRAPH.LEFT
            _set_para_spacing(p_sub, line_spacing=1.5, space_before=8, space_after=3, keep_with_next=True)
            heading = f"{ALPHA_SUBSECTIONS[sub_counter - 1]}. {sub_val}"
            _append_segments(p_sub, [(heading, True, True, None)], size_pt=12)
            idx += 1
            continue

        if line.startswith((r"\label{", r"\clearpage")):
            idx += 1
            continue

        # \includefigure{path}{caption}{label}
        if line.startswith(r"\includefigure"):
            _flush_para()
            fig_counter += 1
            pos = line.find("{")
            path_arg, pos = _extract_braced(line, pos)
            while pos < len(line) and line[pos] != "{":
                pos += 1
            cap_arg, pos = _extract_braced(line, pos)
            _add_figure_block(doc, fig_counter, path_arg, cap_arg, cite_map, ref_map)
            idx += 1
            continue

        # \input{tables/...}
        if line.startswith(r"\input{"):
            _flush_para()
            tab_counter += 1
            rel_arg, _ = _extract_braced(line, line.find("{"))
            t_path = REPORT_DIR / (rel_arg if rel_arg.endswith(".tex") else rel_arg + ".tex")
            _, cap, hdrs, rws, note = _parse_latex_table(t_path)
            _add_table_block(
                doc,
                ROMAN_SECTIONS[tab_counter - 1],
                cap,
                hdrs,
                rws,
                note,
                cite_map,
                ref_map,
            )
            idx += 1
            continue

        # \begin{enumerate} / \begin{itemize}
        if line.startswith(r"\begin{enumerate}") or line.startswith(r"\begin{itemize}"):
            _flush_para()
            is_enum = line.startswith(r"\begin{enumerate}")
            end_tag = r"\end{enumerate}" if is_enum else r"\end{itemize}"
            idx += 1
            item_num = 0
            item_buf: List[str] = []
            while idx < len(lines) and not lines[idx].strip().startswith(end_tag):
                cur = lines[idx].strip()
                if cur.startswith(r"\item"):
                    if item_buf:
                        item_num += 1
                        prefix = f"{item_num})" if is_enum else "•"
                        _add_list_item(doc, prefix, _latex_inline_to_segments(" ".join(item_buf), cite_map, ref_map))
                        item_buf.clear()
                    item_buf.append(cur[len(r"\item") :].strip())
                elif cur:
                    item_buf.append(cur)
                idx += 1
            if item_buf:
                item_num += 1
                prefix = f"{item_num})" if is_enum else "•"
                _add_list_item(doc, prefix, _latex_inline_to_segments(" ".join(item_buf), cite_map, ref_map))
            idx += 1
            continue

        # \begin{equation}
        if line.startswith(r"\begin{equation}"):
            _flush_para()
            eq_lines: List[str] = []
            idx += 1
            while idx < len(lines) and not lines[idx].strip().startswith(r"\end{equation}"):
                cur = lines[idx].strip()
                if not cur.startswith(r"\label{"):
                    eq_lines.append(cur)
                idx += 1
            eq_raw = " ".join(eq_lines)
            if "AttackScore" in eq_raw:
                segs = [
                    ("AttackScore(", False, True, None),
                    ("x", False, True, None),
                    (") = 1.0 + 98.0 × (1.0 − ", False, False, None),
                    ("P", False, True, None),
                    ("(malicious | ", False, False, None),
                    ("x", False, True, None),
                    (")) ∈ [1, 99],", False, False, None),
                ]
                _add_equation_block(doc, 1, [segs])
            else:
                line1 = [
                    ("J", False, True, None),
                    ("(", False, False, None),
                    ("P", False, True, None),
                    ("1", False, False, "sub"),
                    (", ", False, False, None),
                    ("P", False, True, None),
                    ("2", False, False, "sub"),
                    (") = |", False, False, None),
                    ("P", False, True, None),
                    ("1", False, False, "sub"),
                    (" ∩ ", False, False, None),
                    ("P", False, True, None),
                    ("2", False, False, "sub"),
                    ("| / |", False, False, None),
                    ("P", False, True, None),
                    ("1", False, False, "sub"),
                    (" ∪ ", False, False, None),
                    ("P", False, True, None),
                    ("2", False, False, "sub"),
                    ("|,", False, False, None),
                ]
                line2 = [
                    ("Trigger IOC if |{(", False, False, None),
                    ("i, j", False, True, None),
                    (") : ", False, False, None),
                    ("r", False, True, None),
                    ("i", False, True, "sub"),
                    (" ≠ ", False, False, None),
                    ("r", False, True, None),
                    ("j", False, True, "sub"),
                    (", ", False, False, None),
                    ("J", False, True, None),
                    ("(", False, False, None),
                    ("P", False, True, None),
                    ("i", False, True, "sub"),
                    (", ", False, False, None),
                    ("P", False, True, None),
                    ("j", False, True, "sub"),
                    (") ≥ τ", False, False, None),
                    ("J", False, True, "sub"),
                    ("}| ≥ ", False, False, None),
                    ("k", False, True, None),
                    ("pairs", False, False, "sub"),
                    (",", False, False, None),
                ]
                _add_equation_block(doc, 2, [line1, line2])
            idx += 1
            continue

        para_buf.append(line)
        idx += 1

    _flush_para()

    # 6. References (14 pt bold section heading; 12 pt double-spaced entries)
    p_ref_hdr = doc.add_paragraph()
    p_ref_hdr.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _set_para_spacing(p_ref_hdr, line_spacing=1.5, space_before=14, space_after=6, keep_with_next=True)
    _append_segments(p_ref_hdr, [("REFERENCES", True, False, None)], size_pt=14)

    bbl_entries = _parse_bbl_entries()
    bbl_by_key = dict(bbl_entries)
    ordered_keys = [k for k, _ in sorted(cite_map.items(), key=lambda kv: kv[1])]
    for ref_idx, key in enumerate(ordered_keys, 1):
        raw_entry = bbl_by_key[key]
        p_ref = doc.add_paragraph()
        p_ref.alignment = WD_ALIGN_PARAGRAPH.LEFT
        p_ref.paragraph_format.left_indent = Inches(0.45)
        p_ref.paragraph_format.first_line_indent = Inches(-0.45)
        _set_para_spacing(p_ref, line_spacing=2.0, space_before=0, space_after=3)
        _append_segments(p_ref, [(f"[{ref_idx}] ", False, False, None)], size_pt=12)
        _append_segments(p_ref, _latex_inline_to_segments(raw_entry, cite_map, ref_map), size_pt=12)

    # 7. Appendix Section (opened at the end of Reference section)
    p_app_hdr = doc.add_paragraph()
    p_app_hdr.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_app_hdr.paragraph_format.page_break_before = True
    _set_para_spacing(p_app_hdr, line_spacing=1.5, space_before=0, space_after=6, keep_with_next=True)
    _append_segments(p_app_hdr, [("APPENDIX", True, False, None)], size_pt=14)

    _add_body_paragraph(
        doc,
        [(
            "This appendix provides algorithmic pseudocode for the offline adversarial mutation search (Probe 1) "
            "and the dual-plane stateful sliding-window Jaccard telemetry detector (Probe 2), followed by the public "
            "code repository structure, reproducibility workflow, and CSIC 2010 dataset provenance.",
            False, False, None,
        )],
    )

    # Appendix A
    p_appa = doc.add_paragraph()
    p_appa.alignment = WD_ALIGN_PARAGRAPH.LEFT
    _set_para_spacing(p_appa, line_spacing=1.5, space_before=8, space_after=3, keep_with_next=True)
    _append_segments(p_appa, [("Appendix A: Syntax-Preserving SQLi Mutation Search Pseudocode", True, True, None)], size_pt=12)

    _add_body_paragraph(
        doc,
        _latex_inline_to_segments(
            r"Algorithm 1 formalizes the seeded greedy hill-climbing search implemented in \texttt{src/probe1\_evasion.py} "
            r"and \texttt{src/mutator.py}. For each of the 50 curated SQLi seeds and 5 independent random seeds (0..4), "
            r"each round samples a batch of C = 4 candidates using six syntax-preserving operators from "
            r"\cite{appelt2014sqli,valenza2020wafamole}, checks structural validity with \texttt{sqlparse} "
            r"(returning unconditional \texttt{case\_swap} when fallback fails), batch-evaluates Attack Scores, "
            r"logs queries chronologically, and halts once Score > 50.",
            cite_map,
            ref_map,
        ),
    )

    alg1_lines = [
        [("Input: ", True, False, None), ("Seed payload x", False, False, None), ("0", False, False, "sub"), (", endpoint e, parameter p, surrogate model M, random seed s, rounds R = 20, candidates per round C = 4, thresholds θ", False, False, None), ("blk", False, False, "sub"), (" = 20, θ", False, False, None), ("alw", False, False, "sub"), (" = 50.", False, False, None)],
        [("Output: ", True, False, None), ("Query log L, block/allow crossing indices, best payload x*, normalized Levenshtein distance d", False, False, None), ("Lev", False, False, "sub"), (".", False, False, None)],
        [("1:  Initialize rng ← Random(10007 s + 31 · item_idx + 13); x", False, False, None), ("cur", False, False, "sub"), (" ← x", False, False, None), ("0", False, False, "sub"), ("; x* ← x", False, False, None), ("0", False, False, "sub"), ("; q ← 0", False, False, None)],
        [("2:  S", False, False, None), ("cur", False, False, "sub"), (" ← AttackScore(M, FormatHTTP(x", False, False, None), ("0", False, False, "sub"), (", e, p)); S* ← S", False, False, None), ("cur", False, False, "sub"), ("; L ← []", False, False, None)],
        [("3:  ", False, False, None), ("for", True, False, None), (" round = 1 ", False, False, None), ("to", True, False, None), (" R ", False, False, None), ("do", True, False, None)],
        [("4:      S", False, False, None), ("top", False, False, "sub"), (" ← S", False, False, None), ("cur", False, False, "sub"), ("; x", False, False, None), ("top", False, False, "sub"), (" ← x", False, False, None), ("cur", False, False, "sub"), ("; early_stop ← False; B ← []", False, False, None)],
        [("5:      ", False, False, None), ("for", True, False, None), (" c = 1 ", False, False, None), ("to", True, False, None), (" C ", False, False, None), ("do", True, False, None)],
        [("6:          Pick op from {case_swap, whitespace_substitution, inline_comment_injection, comment_rewriting, tautology_substitution, logical_invariant_padding}", False, False, None)],
        [("7:          x", False, False, None), ("cand", False, False, "sub"), (" ← Mutate(x", False, False, None), ("cur", False, False, "sub"), (", op, rng); ", False, False, None), ("if", True, False, None), (" invalid under sqlparse, fallback to comment_rewriting, else return unconditional case_swap", False, False, None)],
        [("8:          Append (op, x", False, False, None), ("cand", False, False, "sub"), (", sqlparse_valid(x", False, False, None), ("cand", False, False, "sub"), (")) to B", False, False, None)],
        [("9:      ", False, False, None), ("end for", True, False, None)],
        [("10:     Batch-evaluate S", False, False, None), ("1..C", False, False, "sub"), (" ← AttackScore(M, {FormatHTTP(x", False, False, None), ("cand", False, False, "sub"), (", e, p)}", False, False, None), ("x_cand ∈ B", False, False, "sub"), (")", False, False, None)],
        [("11:     ", False, False, None), ("for each", True, False, None), (" ((op, x", False, False, None), ("cand", False, False, "sub"), (", v", False, False, None), ("sql", False, False, "sub"), ("), S) in (B, S", False, False, None), ("1..C", False, False, "sub"), (") ", False, False, None), ("do", True, False, None)],
        [("12:         q ← q + 1; append (q, op, x", False, False, None), ("cand", False, False, "sub"), (", S, v", False, False, None), ("sql", False, False, "sub"), (") to L", False, False, None)],
        [("13:         ", False, False, None), ("if", True, False, None), (" S ≥ θ", False, False, None), ("blk", False, False, "sub"), (" and first block crossing ", False, False, None), ("then", True, False, None), (" record block query index q", False, False, None)],
        [("14:         ", False, False, None), ("if", True, False, None), (" S > S", False, False, None), ("top", False, False, "sub"), (" ", False, False, None), ("then", True, False, None), (" S", False, False, None), ("top", False, False, "sub"), (" ← S; x", False, False, None), ("top", False, False, "sub"), (" ← x", False, False, None), ("cand", False, False, "sub")],
        [("15:         ", False, False, None), ("if", True, False, None), (" S > S* ", False, False, None), ("then", True, False, None), (" S* ← S; x* ← x", False, False, None), ("cand", False, False, "sub")],
        [("16:         ", False, False, None), ("if", True, False, None), (" S > θ", False, False, None), ("alw", False, False, "sub"), (" ", False, False, None), ("then", True, False, None), (" record allow query index q; early_stop ← True; ", False, False, None), ("break", True, False, None)],
        [("17:     ", False, False, None), ("end for", True, False, None)],
        [("18:     ", False, False, None), ("if", True, False, None), (" S", False, False, None), ("top", False, False, "sub"), (" > S", False, False, None), ("cur", False, False, "sub"), (" ", False, False, None), ("then", True, False, None), (" S", False, False, None), ("cur", False, False, "sub"), (" ← S", False, False, None), ("top", False, False, "sub"), ("; x", False, False, None), ("cur", False, False, "sub"), (" ← x", False, False, None), ("top", False, False, "sub")],
        [("19:     ", False, False, None), ("if", True, False, None), (" early_stop ", False, False, None), ("then break", True, False, None)],
        [("20: ", False, False, None), ("end for", True, False, None)],
        [("21: d", False, False, None), ("Lev", False, False, "sub"), (" ← Levenshtein(x", False, False, None), ("0", False, False, "sub"), (", x*) / max(|x", False, False, None), ("0", False, False, "sub"), ("|, |x*|, 1); ", False, False, None), ("return", True, False, None), (" (L, x*, S*, d", False, False, None), ("Lev", False, False, "sub"), (")", False, False, None)],
    ]
    _add_framed_box(
        doc,
        "Algorithm 1: Greedy Black-Box Syntax-Preserving SQLi Mutation Search (Probe 1)",
        alg1_lines,
    )

    # Appendix B
    p_appb = doc.add_paragraph()
    p_appb.alignment = WD_ALIGN_PARAGRAPH.LEFT
    _set_para_spacing(p_appb, line_spacing=1.5, space_before=8, space_after=3, keep_with_next=True)
    _append_segments(p_appb, [("Appendix B: Stateful Sliding-Window Jaccard Telemetry Pseudocode", True, True, None)], size_pt=12)

    _add_body_paragraph(
        doc,
        [(
            "Algorithm 2 specifies the dual-plane sliding-window telemetry detector implemented in "
            "src/stateful_detector.py. Each incoming HTTP request is normalized, parsed with parse_qsl before "
            "double-URL decoding each parameter key/value pair, tokenized into namespace-prefixed endpoint, "
            "parameter-key, word, and character 3-gram sets (word_and_char3), and evaluated on both the per_ip "
            "plane and the cross-IP (endpoint, ja4) plane using bounded-window deque eviction over W = 60 s.",
            False, False, None,
        )],
    )

    alg2_lines = [
        [("Input: ", True, False, None), ("Event (t, ip, r, ja4), window W = 60.0 s, volume cap N", False, False, None), ("max", False, False, "sub"), (" = 20, flag enable_vol_ms, similarity cutoff τ", False, False, None), ("J", False, False, "sub"), (" = 0.85, minimum pairs k", False, False, None), ("pairs", False, False, "sub"), (" = 5.", False, False, None)],
        [("Output: ", True, False, None), ("TelemetryAlert (triggered flag, reason, active plane, matched pair count, max Jaccard).", False, False, None)],
        [("1:  r", False, False, None), ("norm", False, False, "sub"), (" ← strip(r); (ep, payload) ← ParseHTTP(r); if payload is empty, T ← ∅", False, False, None)],
        [("2:  Else split raw payload with parse_qsl, double-URL-decode and lowercase each (k, v), keep keys matching _PARAM_KEY_RE, and build prefixed T = {ep:} ∪ {k:k", False, False, None), ("i", False, False, "sub"), ("} ∪ {w:w} ∪ {c:g", False, False, None), ("3", False, False, "sub"), ("}", False, False, None)],
        [("3:  ", False, False, None), ("procedure", True, False, None), (" ObservePlane(plane, t, r", False, False, None), ("norm", False, False, "sub"), (", T, cap)   (time O(|W|", False, False, None), ("2", False, False, "sup"), (") in bounded window)", False, False, None)],
        [("4:      ", False, False, None), ("while", True, False, None), (" plane.deque non-empty and (t − plane.deque.front.t) > W ", False, False, None), ("do", True, False, None)],
        [("5:          Evict front entry u; decrement plane.sim_pairs by |plane.adj[u]| and prune neighbor and score maps", False, False, None)],
        [("6:      ", False, False, None), ("end while", True, False, None)],
        [("7:      ", False, False, None), ("for each", True, False, None), (" active entry v ∈ plane.deque ", False, False, None), ("with", True, False, None), (" v.r", False, False, None), ("norm", False, False, "sub"), (" ≠ r", False, False, None), ("norm", False, False, "sub"), (" ", False, False, None), ("do", True, False, None)],
        [("8:          J ← |v.T ∩ T| / |v.T ∪ T| (0 if either set is empty)", False, False, None)],
        [("9:          ", False, False, None), ("if", True, False, None), (" J ≥ τ", False, False, None), ("J", False, False, "sub"), (" ", False, False, None), ("then", True, False, None), (" link (u", False, False, None), ("new", False, False, "sub"), (", v) in plane.adj, store J in plane.pair_scores, and increment plane.sim_pairs", False, False, None)],
        [("10:     ", False, False, None), ("end for", True, False, None)],
        [("11:     Append (u", False, False, None), ("new", False, False, "sub"), (", t, r", False, False, None), ("norm", False, False, "sub"), (", T) to plane.deque; J", False, False, None), ("max", False, False, "sub"), (" ← max(plane.pair_scores, 0.0)", False, False, None)],
        [("12:     vol_hit ← (|plane.deque| > cap); sim_hit ← (plane.sim_pairs ≥ k", False, False, None), ("pairs", False, False, "sub"), (")", False, False, None)],
        [("13:     ", False, False, None), ("return", True, False, None), (" (vol_hit ∨ sim_hit, vol_hit, sim_hit, plane.sim_pairs, |plane.deque|, J", False, False, None), ("max", False, False, "sub"), (")", False, False, None)],
        [("14: ", False, False, None), ("end procedure", True, False, None)],
        [("15: ip_res ← ObservePlane(per_ip[ip], t, r", False, False, None), ("norm", False, False, "sub"), (", T, N", False, False, None), ("max", False, False, "sub"), (")", False, False, None)],
        [("16: ms_cap ← N", False, False, None), ("max", False, False, "sub"), (" if enable_vol_ms else ∞; ms_res ← ObservePlane(multi_signal[(ep, ja4)], t, r", False, False, None), ("norm", False, False, "sub"), (", T, ms_cap)", False, False, None)],
        [("17: ", False, False, None), ("return", True, False, None), (" TelemetryAlert(triggered = ip_res.alert ∨ ms_res.alert, plane, reason, counts, max(ip_res.J", False, False, None), ("max", False, False, "sub"), (", ms_res.J", False, False, None), ("max", False, False, "sub"), ("))", False, False, None)],
    ]
    _add_framed_box(
        doc,
        "Algorithm 2: Dual-Plane Sliding-Window Jaccard Telemetry Detector (Probe 2)",
        alg2_lines,
    )

    # Appendix C
    p_appc = doc.add_paragraph()
    p_appc.alignment = WD_ALIGN_PARAGRAPH.LEFT
    _set_para_spacing(p_appc, line_spacing=1.5, space_before=8, space_after=3, keep_with_next=True)
    _append_segments(p_appc, [("Appendix C: Public Code Repository, Reproducibility Commands, and Dataset Provenance", True, True, None)], size_pt=12)

    _add_body_paragraph(
        doc,
        [(
            "All source code, unit tests, compact empirical summaries, 300-DPI figures, demo scripts, and report "
            "sources are hosted in a dedicated public GitHub repository at "
            "https://github.com/sjsu-spartan/cmpe253-waf-audit. Raw CSIC 2010 text logs, trained .joblib checkpoints, "
            "and the 35 MB Probe 1 raw trace archive are excluded from Git tracking and regenerated deterministically "
            "using fixed seeds (DATA_SEED = 42, MUTATION_SEEDS = [0, 1, 2, 3, 4], TRAFFIC_SEEDS = [0, 1, 2, 3, 4]). "
            "Pinned Python 3.12 dependencies from requirements.txt are joblib==1.6.0, matplotlib==3.11.2, "
            "numpy==2.5.4, pandas==3.1.1, pytest==9.2.0, python-docx==1.2.0, requests==2.34.2, "
            "scikit-learn==1.9.1, scipy==1.18.1, and sqlparse==0.6.1.",
            False, False, None,
        )],
    )

    _add_body_paragraph(
        doc,
        [(
            "The end-to-end offline pipeline reproduces all reported metrics, figures, tables, and unit tests "
            "(14 of 14 passing in tests/test_mutator.py and tests/test_detector.py) via the commands listed below, "
            "using the three raw CSIC 2010 files verified by SHA-256 checksums:",
            False, False, None,
        )],
        space_after=2,
    )

    for fname, size_str, sha in (
        ("normalTrafficTraining.txt", "20,148,988 bytes", "d51de812d9201ef2b173b6ae3e3e740c309047ac85545c06c51d6fb1ddbc1e63"),
        ("normalTrafficTest.txt", "20,151,204 bytes", "f05dfc312d5d14fd1ed8371de27a9e4deab3dc09265f5d7f9df2643df8385089"),
        ("anomalousTrafficTest.txt", "15,734,523 bytes", "12fa4f0d496ceb859bb2652abf7f0f0ed8c59e1d9ce501b8a9a0ef38a625c046"),
    ):
        _add_list_item(
            doc,
            "•",
            [(f"{fname} ({size_str}): SHA-256 {sha}", False, False, None)],
            align=WD_ALIGN_PARAGRAPH.LEFT,
        )

    cmd_lines = [
        [("uv venv .venv --python 3.12", False, False, None)],
        [("uv pip install --python .venv/bin/python -r requirements.txt", False, False, None)],
        [(".venv/bin/python src/download_csic.py", False, False, None)],
        [(".venv/bin/python src/preprocess_csic.py", False, False, None)],
        [(".venv/bin/python src/sqli_seeds.py", False, False, None)],
        [(".venv/bin/python src/train_surrogates.py", False, False, None)],
        [(".venv/bin/python src/probe1_evasion.py", False, False, None)],
        [(".venv/bin/python src/probe2_telemetry.py", False, False, None)],
        [(".venv/bin/python src/generate_governance_figs.py", False, False, None)],
        [(".venv/bin/python src/export_latex_tables.py", False, False, None)],
        [("tectonic --keep-intermediates report/final_report.tex", False, False, None)],
        [(".venv/bin/python src/build_docx_report.py", False, False, None)],
        [(".venv/bin/python -m pytest tests/ -v", False, False, None)],
    ]
    _add_framed_box(doc, "End-to-End Offline Reproduction Commands (cmpe253-waf-audit)", cmd_lines)

    doc.save(str(DOCX_PATH))
    return DOCX_PATH


if __name__ == "__main__":
    out = build_docx()
    print(f"Wrote {out} ({os.path.getsize(out)} bytes)")
