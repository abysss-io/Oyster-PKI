from __future__ import annotations

import segno
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QImage, QPixmap

QR_QUIET_ZONE = 4
QR_MIN_SCALE = 4
QR_TARGET_PX = 224
QR_ERROR_LEVEL = "m"
_DARK = QColor(0, 0, 0)
_LIGHT = QColor(255, 255, 255)


def qr_matrix(text: str) -> tuple[tuple[int, ...], ...]:
    code = segno.make(text, error=QR_ERROR_LEVEL, micro=False)
    return tuple(tuple(row) for row in code.matrix_iter(border=QR_QUIET_ZONE))


def qr_pixmap(text: str, target: int = QR_TARGET_PX, dpr: float = 1.0) -> QPixmap:
    matrix = qr_matrix(text)
    modules = len(matrix)
    scale = max(QR_MIN_SCALE, round(target * dpr / modules))
    image = QImage(modules, modules, QImage.Format.Format_RGB32)
    for y, row in enumerate(matrix):
        for x, bit in enumerate(row):
            image.setPixelColor(x, y, _DARK if bit else _LIGHT)
    side = modules * scale
    mode = Qt.TransformationMode.FastTransformation
    pixmap = QPixmap.fromImage(image.scaled(side, side, Qt.AspectRatioMode.IgnoreAspectRatio, mode))
    pixmap.setDevicePixelRatio(dpr)
    return pixmap
