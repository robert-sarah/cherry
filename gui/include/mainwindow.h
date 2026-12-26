// Cherry GUI - Main window (Wireshark-like dockable analysis workspace).
#pragma once

#include <QMainWindow>
#include <QThread>
#include <QLabel>
#include <QPlainTextEdit>
#include <QTableWidget>
#include "analysisworker.h"
#include "hexview.h"
#include "disasmview.h"
#include "cfgwidget.h"

namespace cherry::gui {

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;

    void openFile(const QString& path);

protected:
    void dragEnterEvent(QDragEnterEvent* e) override;
    void dropEvent(QDropEvent* e) override;

private slots:
    void onOpen();
    void onExportReport();
    void onExportDOT();
    void onAnalysisReport(const QString& text);
    void onFunctionReady(const cherry::cfg::Function& fn);
    void onBlockSelected(qulonglong start);
    void onError(const QString& msg);

private:
    void buildDocks();
    void buildMenus();
    void populateOverview();

    // Central widget
    DisasmView* disasmView_ = nullptr;

    // Dockable panels
    HexView*     hexView_ = nullptr;
    CFGWidget*   cfgWidget_ = nullptr;
    QPlainTextEdit* reportView_ = nullptr;
    QTableWidget* overviewTable_ = nullptr;
    QTableWidget* importTable_ = nullptr;
    QTableWidget* stringTable_ = nullptr;
    QTableWidget* sectionTable_ = nullptr;

    // Worker thread
    QThread workerThread_;
    AnalysisWorker* worker_ = nullptr;

    QString currentPath_;
    cherry::analysis::Report currentReport_;
    cherry::cfg::Function currentFunction_;
    bool hasReport_ = false;
};

} // namespace cherry::gui
