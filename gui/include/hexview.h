// Cherry GUI - Hex dump viewer (offset | hex bytes | ASCII).
#pragma once

#include <QPlainTextEdit>
#include <vector>
#include "cherry/core/types.h"

namespace cherry::gui {

class HexView : public QPlainTextEdit {
    Q_OBJECT
public:
    explicit HexView(QWidget* parent = nullptr);
    void setData(const QByteArray& data, u64 baseAddress = 0);
    void gotoAddress(u64 address);

private:
    void render();
    QByteArray data_;
    u64 base_ = 0;
};

} // namespace cherry::gui
