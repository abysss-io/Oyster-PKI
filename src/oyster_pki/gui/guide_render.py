from __future__ import annotations

import re
from dataclasses import dataclass
from html import escape

from PySide6.QtCore import QUrl
from PySide6.QtGui import QImage, QTextDocument

from oyster_pki.facade.guide import CALLOUT_KINDS, GuideSection
from oyster_pki.gui.guide_images import (
    BADGE_SIZE,
    ILLUSTRATION_HEIGHT,
    ILLUSTRATION_WIDTH,
    badge_image,
    illustration_image,
)
from oyster_pki.gui.icons import ICONS, pixmap
from oyster_pki.gui.tokens import (
    FONT_BODY,
    FONT_CAPTION,
    FONT_TITLE,
    SPACE_L,
    SPACE_M,
    SPACE_S,
    SPACE_XL,
    SPACE_XS,
    Tokens,
)

CALLOUT_ICON = 20
CALLOUT_TINT = 0.12
HERO_TINT = 0.08
SCHEME = "guide"
CALLOUT_ICONS = {"tip": "tip", "note": "note", "warning": "alert"}
CALLOUT_LABELS = {"tip": "Tip", "note": "Note", "warning": "Warning"}
CALLOUT_START = re.compile(rf"^> \[!({'|'.join(CALLOUT_KINDS)})\][ \t]*(.*)$", re.IGNORECASE)
STEP_START = re.compile(r"^\d+\.\s+(.*)$")
BODY_INNER = re.compile(r"<body[^>]*>(.*)</body>", re.DOTALL)
PAGE_BREAK = re.compile(r"<!--(?:Start|End)Fragment-->")
LINE_HEIGHT = 150
PARAGRAPH_MARGIN = re.compile(r"(<p[^>]*?)margin-top:\d+px; margin-bottom:\d+px;")
ITEM_MARGIN = re.compile(r"(<li[^>]*?)margin-top:\d+px; margin-bottom:\d+px;")
ITEMS = f"margin-top:0px; margin-bottom:{SPACE_XS}px;"
SPACED = f"margin-top:{SPACE_XS}px; margin-bottom:{SPACE_M}px;"
HEADER_TINT = 0.14
TABLE_BLOCK = re.compile(r"<table.*?</table>", re.DOTALL)
TABLE_OPEN = re.compile(r"<table[^>]*>")
TABLE_ROW = re.compile(r"<tr>.*?</tr>", re.DOTALL)


@dataclass(frozen=True)
class Block:
    kind: str
    text: str = ""
    items: tuple[str, ...] = ()


def mix(top: str, base: str, ratio: float) -> str:
    channels = (
        round(int(top[i : i + 2], 16) * ratio + int(base[i : i + 2], 16) * (1 - ratio))
        for i in (1, 3, 5)
    )
    return "#" + "".join(f"{value:02x}" for value in channels)


def parse_blocks(body: str) -> list[Block]:
    blocks: list[Block] = []
    lines = body.splitlines()
    index = 0
    while index < len(lines):
        block, index = _next_block(lines, index)
        if block.kind != "markdown" or block.text.strip():
            blocks.append(block)
    return blocks


def _next_block(lines: list[str], start: int) -> tuple[Block, int]:
    callout = CALLOUT_START.match(lines[start])
    if callout:
        return _callout(lines, start, callout)
    if STEP_START.match(lines[start]):
        return _steps(lines, start)
    end = start + 1
    while end < len(lines) and not _starts_special(lines[end]):
        end += 1
    return Block("markdown", "\n".join(lines[start:end])), end


def _starts_special(line: str) -> bool:
    return bool(CALLOUT_START.match(line) or STEP_START.match(line))


def _callout(lines: list[str], start: int, match: re.Match[str]) -> tuple[Block, int]:
    parts, end = [match.group(2)], start + 1
    while end < len(lines) and lines[end].startswith(">"):
        parts.append(lines[end][1:].strip())
        end += 1
    return Block(match.group(1).lower(), " ".join(p for p in parts if p)), end


def _steps(lines: list[str], start: int) -> tuple[Block, int]:
    items: list[str] = []
    end = start
    while end < len(lines):
        match = STEP_START.match(lines[end])
        if match:
            items.append(match.group(1))
        elif lines[end].startswith("   ") and items:
            items[-1] += " " + lines[end].strip()
        else:
            break
        end += 1
    return Block("steps", items=tuple(items)), end


def fragment_html(markdown: str, t: Tokens) -> str:
    source = QTextDocument()
    source.setMarkdown(markdown)
    inner = BODY_INNER.search(source.toHtml())
    html = PAGE_BREAK.sub("", inner.group(1) if inner else "").strip()
    return _style_tables(_style_text(html, t), t)


def inline_html(markdown: str, t: Tokens) -> str:
    return re.sub(r"^<p[^>]*>|</p>$", "", fragment_html(markdown, t).strip())


def _style_text(html: str, t: Tokens) -> str:
    html = PARAGRAPH_MARGIN.sub(lambda m: m.group(1) + SPACED, html)
    html = ITEM_MARGIN.sub(lambda m: m.group(1) + ITEMS, html)
    code = f"font-family:monospace; color:{t.accent}; background-color:{t.surface_alt};"
    return html.replace("font-family:'monospace';", code)


def _style_tables(html: str, t: Tokens) -> str:
    return TABLE_BLOCK.sub(lambda match: _table(match.group(0), t), html)


def _table(html: str, t: Tokens) -> str:
    html = TABLE_OPEN.sub(
        f'<table width="100%" border="0" cellspacing="0" cellpadding="{SPACE_S}">', html
    )
    html = html.replace(SPACED, "margin-top:0px; margin-bottom:0px;")
    rows = enumerate(TABLE_ROW.findall(html))
    for index, row in rows:
        shade = (
            mix(t.accent, t.surface, HEADER_TINT)
            if index == 0
            else (t.surface_alt if index % 2 == 0 else t.surface)
        )
        html = html.replace(row, row.replace("<td>", f'<td bgcolor="{shade}">'), 1)
    return f'{html}<p style="margin:0; font-size:{SPACE_S}px">&nbsp;</p>'


def block_html(block: Block, t: Tokens) -> str:
    if block.kind == "markdown":
        return fragment_html(block.text, t)
    if block.kind == "steps":
        return _steps_html(block.items, t)
    return _callout_html(block, t)


def _steps_html(items: tuple[str, ...], t: Tokens) -> str:
    rows = "".join(
        f'<tr><td width="{BADGE_SIZE + SPACE_M}" valign="top">'
        f'<img src="{SCHEME}:step-{number}" width="{BADGE_SIZE}" height="{BADGE_SIZE}"></td>'
        f'<td valign="middle">{inline_html(text, t)}</td></tr>'
        for number, text in enumerate(items, 1)
    )
    return f'<table width="100%" cellspacing="0" cellpadding="{SPACE_S}">{rows}</table>'


def _callout_html(block: Block, t: Tokens) -> str:
    color = _callout_color(block.kind, t)
    tint = mix(color, t.surface, CALLOUT_TINT)
    label = CALLOUT_LABELS[block.kind]
    return (
        f'<table width="100%" cellspacing="0" cellpadding="{SPACE_M}"><tr>'
        f'<td width="{SPACE_XS}" bgcolor="{color}" style="padding:0px"></td>'
        f'<td width="{CALLOUT_ICON + SPACE_S}" valign="top" bgcolor="{tint}">'
        f'<img src="{SCHEME}:callout-{block.kind}" width="{CALLOUT_ICON}" height="{CALLOUT_ICON}">'
        f'</td><td valign="top" bgcolor="{tint}">'
        f'<span style="color:{color}"><b>{label}</b></span><br>{inline_html(block.text, t)}'
        "</td></tr></table>"
    )


def _callout_color(kind: str, t: Tokens) -> str:
    return {"tip": t.success, "note": t.accent, "warning": t.warning}[kind]


def hero_html(item: GuideSection, t: Tokens) -> str:
    tint = mix(t.accent, t.surface, HERO_TINT)
    picture = (
        f'<td width="{ILLUSTRATION_WIDTH + SPACE_L}" align="right" valign="middle" '
        f'bgcolor="{tint}"><img src="{SCHEME}:illustration" width="{ILLUSTRATION_WIDTH}" '
        f'height="{ILLUSTRATION_HEIGHT}"></td>'
        if item.illustration
        else ""
    )
    return (
        f'<table width="100%" cellspacing="0" cellpadding="{SPACE_XL}"><tr>'
        f'<td valign="middle" bgcolor="{tint}">'
        f'<span style="color:{t.accent}; font-size:{FONT_CAPTION}px; letter-spacing:1px">'
        f"<b>{escape(item.group.upper())}</b></span>"
        f'<p style="margin:{SPACE_XS}px 0 {SPACE_S}px 0; font-size:{FONT_TITLE + 4}px; '
        f'color:{t.text}"><b>{escape(item.title)}</b></p>'
        f'<span style="color:{t.muted}; font-size:{FONT_BODY + 1}px">{escape(item.summary)}</span>'
        f"</td>{picture}</tr></table>"
    )


def document_css(t: Tokens) -> str:
    return f"""
body {{ color: {t.text}; font-size: {FONT_BODY}px; }}
h1, h2, h3 {{ color: {t.text}; }}
h2 {{ font-size: {FONT_TITLE - 6}px; margin-top: {SPACE_XL}px; }}
h3 {{ font-size: {FONT_BODY + 2}px; margin-top: {SPACE_L}px; }}
p, li {{ color: {t.text}; line-height: {LINE_HEIGHT}%; }}
em {{ color: {t.muted}; }}
strong {{ color: {t.text}; }}
code {{ color: {t.accent}; background-color: {t.surface_alt}; }}
table {{ border-collapse: collapse; }}
th {{ background-color: {t.surface_alt}; color: {t.muted}; padding: {SPACE_S}px; }}
td {{ color: {t.text}; }}
a {{ color: {t.accent}; }}
"""


def section_html(item: GuideSection, t: Tokens) -> str:
    spacer = f'<p style="margin:0; font-size:{SPACE_S}px">&nbsp;</p>'
    body = spacer.join(block_html(block, t) for block in parse_blocks(item.body))
    return f"{hero_html(item, t)}{spacer}{body}"


def resources(item: GuideSection, t: Tokens) -> dict[str, QImage]:
    found = {f"callout-{kind}": _icon_image(CALLOUT_ICONS[kind], t, kind) for kind in CALLOUT_KINDS}
    steps = max((len(b.items) for b in parse_blocks(item.body) if b.kind == "steps"), default=0)
    for number in range(1, steps + 1):
        found[f"step-{number}"] = badge_image(number, t)
    if item.illustration:
        found["illustration"] = illustration_image(item.illustration, t)
    return found


def _icon_image(name: str, t: Tokens, kind: str) -> QImage:
    color = _callout_color(kind, t)
    return pixmap(name, color, CALLOUT_ICON).toImage()


def register(document: QTextDocument, item: GuideSection, t: Tokens) -> None:
    for name, image in resources(item, t).items():
        url = QUrl(f"{SCHEME}:{name}")
        document.addResource(QTextDocument.ResourceType.ImageResource, url, image)


def icon_exists(name: str) -> bool:
    return bool(name) and (ICONS / f"{name}.svg").is_file()
