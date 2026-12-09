from __future__ import annotations

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
pytest.importorskip("pytestqt")

from pytestqt.qtbot import QtBot

from oyster_pki.gui.qr import QR_QUIET_ZONE, qr_matrix, qr_pixmap

URI = "otpauth://totp/Oyster:vault?secret=JBSWY3DPEHPK3PXP&issuer=Oyster"
BLACK = "#000000"
WHITE = "#ffffff"


def test_pixmap_is_black_on_white_with_quiet_zone(qtbot: QtBot) -> None:
    image = qr_pixmap(URI).toImage()
    pixels = {
        image.pixelColor(x, y).name() for x in range(image.width()) for y in range(image.height())
    }

    assert pixels == {BLACK, WHITE}
    assert all(image.pixelColor(x, 0).name() == WHITE for x in range(image.width()))
    assert image.width() == image.height()


def test_pixmap_uses_integer_module_scale_near_target(qtbot: QtBot) -> None:
    modules = len(qr_matrix(URI))
    side = qr_pixmap(URI, 224).width()

    assert side % modules == 0
    assert 200 <= side <= 240


def test_matrix_has_quiet_zone_and_finder_corner() -> None:
    matrix = qr_matrix(URI)

    assert not any(matrix[0]) and not any(row[0] for row in matrix)
    assert all(matrix[QR_QUIET_ZONE][QR_QUIET_ZONE : QR_QUIET_ZONE + 7])


def test_matrix_depends_on_text() -> None:
    assert qr_matrix(URI) == qr_matrix(URI)
    assert qr_matrix(URI) != qr_matrix(URI + "x")


@pytest.mark.parametrize("dpr", [1.25, 1.5, 2.0])
def test_scaled_display_keeps_integer_device_modules(qtbot: QtBot, dpr: float) -> None:
    modules = len(qr_matrix(URI))
    pixmap = qr_pixmap(URI, dpr=dpr)

    assert pixmap.width() % modules == 0
    assert pixmap.devicePixelRatio() == dpr
