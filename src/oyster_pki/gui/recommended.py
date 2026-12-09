from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QComboBox, QSpinBox

from oyster_pki.domain.constants import CertRole, P12Mode
from oyster_pki.domain.profiles import role_defaults

BASE_TEXT_ROLE = Qt.ItemDataRole.UserRole + 1
RECOMMENDED_SUFFIX = "  (recommended)"
ROLE_DEFAULT_KEY = "(recommended for this kind)"
ROLE_DEFAULT = "(recommended)"
P12_DEFAULT = f"(recommended: {P12Mode.MODERN.value})"


def tag_recommended(box: QComboBox, value: str) -> None:
    for index in range(box.count()):
        if box.itemData(index, BASE_TEXT_ROLE) is None:
            box.setItemData(index, box.itemText(index), BASE_TEXT_ROLE)
        text = str(box.itemData(index, BASE_TEXT_ROLE))
        mark = RECOMMENDED_SUFFIX if box.itemData(index) == value else ""
        box.setItemText(index, text + mark)


def tag_role(key: QComboBox, digest: QComboBox, days: QSpinBox, role: CertRole) -> None:
    defaults = role_defaults(role, pq=False)
    tag_recommended(key, defaults.key.value)
    tag_recommended(digest, defaults.hash.value)
    days.setSpecialValueText(f"(recommended: {defaults.days})")


def tag_leaf(
    key: QComboBox, digest: QComboBox, days: QSpinBox, bundle: QComboBox, role: CertRole
) -> None:
    tag_role(key, digest, days, role)
    tag_recommended(bundle, P12Mode.MODERN.value)
