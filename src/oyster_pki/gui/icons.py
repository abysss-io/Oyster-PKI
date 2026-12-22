from __future__ import annotations

from functools import lru_cache

from PySide6.QtCore import QByteArray, QSize, Qt
from PySide6.QtGui import QIcon, QImage, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

from oyster_pki.gui.styles_controls import ASSETS

ICONS = ASSETS / "icons"
ICON_SIZE = 18
RENDER_SCALE = 3


@lru_cache(maxsize=128)
def _svg(name: str, color: str) -> QByteArray:
    text = (ICONS / f"{name}.svg").read_text(encoding="utf-8")
    return QByteArray(text.replace("currentColor", color).encode())


def pixmap(name: str, color: str, size: int = ICON_SIZE) -> QPixmap:
    side = size * RENDER_SCALE
    image = QImage(side, side, QImage.Format.Format_ARGB32_Premultiplied)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    QSvgRenderer(_svg(name, color)).render(painter)
    painter.end()
    result = QPixmap.fromImage(image)
    result.setDevicePixelRatio(RENDER_SCALE)
    return result


def icon(name: str, color: str, active: str | None = None) -> QIcon:
    result = QIcon(pixmap(name, color))
    if active is not None:
        result.addPixmap(pixmap(name, active), QIcon.Mode.Normal, QIcon.State.On)
    return result


def icon_size() -> QSize:
    return QSize(ICON_SIZE, ICON_SIZE)
