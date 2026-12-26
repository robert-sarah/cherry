// Cherry GUI - Disassembly listing (address | bytes | mnemonic | operands).
#pragma once

#include <QTableWidget>
#include <vector>
#include "cherry/disasm/x86decoder.h"

namespace cherry::gui {

class DisasmView : public QTableWidget {
    Q_OBJECT
public:
    explicit DisasmView(QWidget* parent = nullptr);
    void setInstructions(const std::vector<disasm::Instruction>& insns);
    void highlightAddress(u64 address);

signals:
    void addressActivated(qulonglong address);
};

} // namespace cherry::gui
