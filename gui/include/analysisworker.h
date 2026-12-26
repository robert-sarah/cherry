// Cherry GUI - Background analysis worker (keeps the UI responsive).
#pragma once

#include <QObject>
#include <QString>
#include <QMetaType>
#include <memory>
#include "cherry/bin/binary.h"
#include "cherry/analysis/analysis.h"
#include "cherry/cfg/cfg.h"

Q_DECLARE_METATYPE(cherry::cfg::Function)

namespace cherry::gui {

class AnalysisWorker : public QObject {
    Q_OBJECT
public:
    explicit AnalysisWorker(QObject* parent = nullptr) : QObject(parent) {}

public slots:
    void run(const QString& path, qulonglong cfgAddr);

signals:
    void progress(const QString& stage);
    void reportReady(const QString& textReport);
    void functionReady(const cherry::cfg::Function& fn);
    void error(const QString& message);
    void finished();
};

} // namespace cherry::gui
