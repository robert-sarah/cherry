// Cherry GUI - Disassembly listing implementation.
#include "disasmview.h"
#include <QHeaderView>
#include <QFont>
#include "cherry/core/types.h"

namespace cherry::gui {

DisasmView::DisasmView(QWidget* parent) : QTableWidget(0, 4, parent) {
    setHorizontalHeaderLabels({tr("Address"), tr("Bytes"), tr("Mnemonic"), tr("Operands")});
    horizontalHeader()->setStretchLastSection(true);
    verticalHeader()->setVisible(false);
    setSelectionBehavior(QAbstractItemView::SelectRows);
    setEditTriggers(QAbstractItemView::NoEditTriggers);
    setFont(QFont("monospace", 10));
    setShowGrid(false);

    connect(this, &QTableWidget::cellDoubleClicked, this, [this](int row, int) {
        bool ok = false;
        qulonglong addr = item(row, 0)->text().toULongLong(&ok, 16);
        if (ok) emit addressActivated(addr);
    });
}

void DisasmView::setInstructions(const std::vector<disasm::Instruction>& insns) {
    setRowCount((int)insns.size());
    for (int r = 0; r < (int)insns.size(); ++r) {
        const auto& i = insns[r];
        setItem(r, 0, new QTableWidgetItem(QString("%1").arg(i.address, 12, 16, QChar('0'))));
        setItem(r, 1, new QTableWidgetItem(
            QString::fromStdString(hexBytes(i.bytes, i.bytes + i.length))));
        setItem(r, 2, new QTableWidgetItem(QString::fromStdString(i.mnemonic)));
        setItem(r, 3, new QTableWidgetItem(QString::fromStdString(i.opStr)));
    }
    resizeColumnsToContents();
}

void DisasmView::highlightAddress(u64 address) {
    for (int r = 0; r < rowCount(); ++r) {
        if (item(r, 0)->text().toULongLong(nullptr, 16) == address) {
            selectRow(r);
            scrollToItem(item(r, 0), QAbstractItemView::PositionAtCenter);
            break;
        }
    }
}

} // namespace cherry::gui
