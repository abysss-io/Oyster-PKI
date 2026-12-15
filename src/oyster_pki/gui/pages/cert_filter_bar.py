from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QHBoxLayout, QLineEdit, QSpinBox, QVBoxLayout, QWidget

from oyster_pki.gui.constants import DAYS_MAX
from oyster_pki.gui.pages.cert_filters import (
    ROLE_LABELS,
    SORT_COLUMNS,
    STATUS_LABELS,
    Filters,
    RoleGroup,
    StatusGroup,
)
from oyster_pki.gui.theme import SPACE_S
from oyster_pki.gui.widgets import button, combo, label, selected

COMBO_CHARS = 12
ANY_DAYS = "(any)"
ASCENDING = "Ascending ▲"
DESCENDING = "Descending ▼"


class CertFilterBar(QWidget):
    changed = Signal()
    sort_requested = Signal(int, Qt.SortOrder)

    def __init__(self) -> None:
        super().__init__()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter by name or note…")
        self.search.setClearButtonEnabled(True)
        self.toggle = button("Filters", "", "Show or hide the advanced filters")
        self.toggle.setCheckable(True)
        self.role = combo([(text, group.value) for group, text in ROLE_LABELS], "Any type")
        self.status = combo([(text, group.value) for group, text in STATUS_LABELS], "Any status")
        self.algo = combo([], "Any algorithm")
        self.within = QSpinBox()
        self.within.setRange(0, DAYS_MAX)
        self.within.setSpecialValueText(ANY_DAYS)
        self.within.setSuffix(" days")
        self.clear_button = button("Clear filters", "ghost")
        self.sort_by = combo([(name, str(index)) for index, name in enumerate(SORT_COLUMNS)])
        self.order = button(ASCENDING, "", "Reverse the sort order")
        for box in (self.role, self.status, self.algo, self.sort_by):
            box.setMinimumContentsLength(COMBO_CHARS)
        self._name_controls()
        self._wire()
        self._layout()

    def _name_controls(self) -> None:
        names = {
            self.search: "Filter by name or note",
            self.role: "Filter by type",
            self.status: "Filter by status",
            self.algo: "Filter by key algorithm",
            self.within: "Expires within days",
            self.sort_by: "Sort by column",
        }
        for widget, name in names.items():
            widget.setAccessibleName(name)

    def _wire(self) -> None:
        self.search.textChanged.connect(lambda _: self.changed.emit())
        for box in (self.role, self.status, self.algo):
            box.currentIndexChanged.connect(lambda _: self.changed.emit())
        self.within.valueChanged.connect(lambda _: self.changed.emit())
        self.toggle.toggled.connect(self._toggled)
        self.clear_button.clicked.connect(self.clear)
        self.sort_by.currentIndexChanged.connect(lambda _: self._emit_sort(self.sort_order()))
        self.order.clicked.connect(self._flip_order)

    def _layout(self) -> None:
        top = QHBoxLayout()
        top.setSpacing(SPACE_S)
        top.addWidget(self.search, 1)
        top.addWidget(self.toggle)
        top.addWidget(label("Sort", "muted"))
        top.addWidget(self.sort_by)
        top.addWidget(self.order)
        self.advanced = QWidget()
        row = QHBoxLayout(self.advanced)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(SPACE_S)
        for widget in (self.role, self.status, self.algo, self.within, self.clear_button):
            row.addWidget(widget)
        row.addStretch(1)
        self.advanced.setVisible(False)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(SPACE_S)
        layout.addLayout(top)
        layout.addWidget(self.advanced)

    def _toggled(self, shown: bool) -> None:
        self.advanced.setVisible(shown)

    def filters(self) -> Filters:
        role, status = selected(self.role), selected(self.status)
        return Filters(
            text=self.search.text(),
            role=RoleGroup(role) if role else None,
            status=StatusGroup(status) if status else None,
            key_algo=selected(self.algo),
            within_days=self.within.value() or None,
        )

    def set_algorithms(self, algorithms: list[str]) -> None:
        keep = selected(self.algo)
        self.algo.blockSignals(True)
        self.algo.clear()
        self.algo.addItem("Any algorithm", None)
        for name in sorted(set(algorithms)):
            self.algo.addItem(name, name)
        index = self.algo.findData(keep)
        self.algo.setCurrentIndex(max(index, 0))
        self.algo.blockSignals(False)

    def clear(self) -> None:
        for widget in (self.search, self.role, self.status, self.algo, self.within):
            widget.blockSignals(True)
        self.search.clear()
        for box in (self.role, self.status, self.algo):
            box.setCurrentIndex(0)
        self.within.setValue(0)
        for widget in (self.search, self.role, self.status, self.algo, self.within):
            widget.blockSignals(False)
        self.changed.emit()

    def sort_order(self) -> Qt.SortOrder:
        descending = self.order.text() == DESCENDING
        return Qt.SortOrder.DescendingOrder if descending else Qt.SortOrder.AscendingOrder

    def show_sort(self, column: int, order: Qt.SortOrder) -> None:
        self.sort_by.blockSignals(True)
        self.sort_by.setCurrentIndex(max(column, 0))
        self.sort_by.blockSignals(False)
        descending = order == Qt.SortOrder.DescendingOrder
        self.order.setText(DESCENDING if descending else ASCENDING)

    def _flip_order(self) -> None:
        flipped = self.order.text() == ASCENDING
        order = Qt.SortOrder.DescendingOrder if flipped else Qt.SortOrder.AscendingOrder
        self.order.setText(DESCENDING if flipped else ASCENDING)
        self._emit_sort(order)

    def _emit_sort(self, order: Qt.SortOrder) -> None:
        self.sort_requested.emit(self.sort_by.currentIndex(), order)
