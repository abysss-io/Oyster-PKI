from __future__ import annotations

from functools import lru_cache

from PySide6.QtCore import QByteArray, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QImage, QPainter
from PySide6.QtSvg import QSvgRenderer

from oyster_pki.gui.styles_controls import ASSETS
from oyster_pki.gui.tokens import Tokens

ILLUSTRATIONS = ASSETS / "guide"
ILLUSTRATION_WIDTH = 208
ILLUSTRATION_HEIGHT = 130
IMAGE_SCALE = 3
BADGE_SIZE = 28
MUTED_PLACEHOLDER = "MUTED"
BADGE_FONT_RATIO = 0.5


@lru_cache(maxsize=64)
def _tinted_svg(path: str, accent: str, muted: str) -> bytes:
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    return text.replace("currentColor", accent).replace(MUTED_PLACEHOLDER, muted).encode()


def illustration_image(name: str, t: Tokens) -> QImage:
    width, height = ILLUSTRATION_WIDTH * IMAGE_SCALE, ILLUSTRATION_HEIGHT * IMAGE_SCALE
    image = QImage(width, height, QImage.Format.Format_ARGB32_Premultiplied)
    image.fill(Qt.GlobalColor.transparent)
    data = _tinted_svg(str(ILLUSTRATIONS / f"{name}.svg"), t.accent, t.muted)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    QSvgRenderer(QByteArray(data)).render(painter, QRectF(0, 0, width, height))
    painter.end()
    return image


def badge_image(number: int, t: Tokens) -> QImage:
    side = BADGE_SIZE * IMAGE_SCALE
    image = QImage(side, side, QImage.Format.Format_ARGB32_Premultiplied)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor(t.accent))
    painter.drawEllipse(0, 0, side, side)
    font = QFont()
    font.setBold(True)
    font.setPixelSize(round(side * BADGE_FONT_RATIO))
    painter.setFont(font)
    painter.setPen(QColor(t.on_accent))
    painter.drawText(QRectF(0, 0, side, side), Qt.AlignmentFlag.AlignCenter, str(number))
    painter.end()
    return image
