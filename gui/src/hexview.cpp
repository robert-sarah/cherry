// Cherry GUI - Hex dump viewer implementation.
#include "hexview.h"
#include <QFont>
#include <QTextCursor>
#include <QTextBlock>
#include <QTextDocument>

namespace cherry::gui {

HexView::HexView(QWidget* parent) : QPlainTextEdit(parent) {
    setReadOnly(true);
    QFont f("monospace");
    f.setStyleHint(QFont::TypeWriter);
    f.setPointSize(10);
    setFont(f);
    setLineWrapMode(QPlainTextEdit::NoWrap);
}

void HexView::setData(const QByteArray& data, u64 baseAddress) {
    data_ = data;
    base_ = baseAddress;
    render();
}

void HexView::render() {
    QString out;
    out.reserve(data_.size() * 3);
    const int rowBytes = 16;
    for (int i = 0; i < data_.size(); i += rowBytes) {
        out += QString("%1  ").arg(base_ + i, 12, 16, QChar('0'));
        QString ascii;
        for (int j = 0; j < rowBytes; ++j) {
            if (i + j < data_.size()) {
                u8 b = (u8)data_.at(i + j);
                out += QString("%1 ").arg(b, 2, 16, QChar('0'));
                ascii += (b >= 0x20 && b < 0x7F) ? QChar(b) : QChar('.');
            } else {
                out += "   ";
            }
            if (j == 7) out += " ";
        }
        out += " |" + ascii + "|\n";
    }
    setPlainText(out);
}

void HexView::gotoAddress(u64 address) {
    if (address < base_) return;
    int row = (int)((address - base_) / 16);
    QTextCursor c(document()->findBlockByLineNumber(row));
    setTextCursor(c);
    centerCursor();
}

} // namespace cherry::gui
