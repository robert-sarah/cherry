// Cherry GUI - Main window implementation.
#include "mainwindow.h"
#include "cherry/report/report.h"
#include <QDockWidget>
#include <QMenuBar>
#include <QToolBar>
#include <QStatusBar>
#include <QFileDialog>
#include <QMessageBox>
#include <QHeaderView>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QMimeData>
#include <QApplication>

namespace cherry::gui {

MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent) {
    setWindowTitle(tr("Cherry — Advanced Binary Analysis Framework"));
    resize(1500, 950);
    setAcceptDrops(true);

    // Central disassembly view.
    disasmView_ = new DisasmView(this);
    setCentralWidget(disasmView_);

    buildDocks();
    buildMenus();

    // Background analysis worker.
    worker_ = new AnalysisWorker();
    worker_->moveToThread(&workerThread_);
    connect(&workerThread_, &QThread::finished, worker_, &QObject::deleteLater);
    connect(worker_, &AnalysisWorker::reportReady, this, &MainWindow::onAnalysisReport);
    connect(worker_, &AnalysisWorker::functionReady, this, &MainWindow::onFunctionReady);
    connect(worker_, &AnalysisWorker::error, this, &MainWindow::onError);
    connect(worker_, &AnalysisWorker::finished, this, [this]() {
        statusBar()->showMessage(tr("Analysis complete"), 4000);
    });
    connect(worker_, &AnalysisWorker::progress, this, [this](const QString& s) {
        statusBar()->showMessage(s);
    });
    workerThread_.start();

    connect(disasmView_, &DisasmView::addressActivated, this, [this](qulonglong a) {
        cfgWidget_->selectBlock(a);
    });
    connect(cfgWidget_, &CFGWidget::blockSelected, this, &MainWindow::onBlockSelected);

    statusBar()->showMessage(tr("Ready — open a binary to begin"));
}

MainWindow::~MainWindow() {
    workerThread_.quit();
    workerThread_.wait();
}

void MainWindow::buildDocks() {
    auto makeDock = [&](const QString& title, QWidget* w, Qt::DockWidgetArea area) {
        auto* d = new QDockWidget(title, this);
        d->setWidget(w);
        d->setObjectName(title);
        addDockWidget(area, d);
        return d;
    };

    hexView_ = new HexView(this);
    cfgWidget_ = new CFGWidget(this);
    reportView_ = new QPlainTextEdit(this);
    reportView_->setReadOnly(true);
    reportView_->setFont(QFont("monospace", 10));

    overviewTable_ = new QTableWidget(0, 2, this);
    overviewTable_->setHorizontalHeaderLabels({tr("Field"), tr("Value")});
    overviewTable_->horizontalHeader()->setStretchLastSection(true);
    overviewTable_->verticalHeader()->setVisible(false);

    sectionTable_ = new QTableWidget(0, 5, this);
    sectionTable_->setHorizontalHeaderLabels(
        {tr("Section"), tr("Address"), tr("Size"), tr("Entropy"), tr("Flags")});
    sectionTable_->horizontalHeader()->setStretchLastSection(true);
    sectionTable_->verticalHeader()->setVisible(false);

    importTable_ = new QTableWidget(0, 3, this);
    importTable_->setHorizontalHeaderLabels({tr("Library"), tr("Symbol"), tr("Address")});
    importTable_->horizontalHeader()->setStretchLastSection(true);
    importTable_->verticalHeader()->setVisible(false);

    stringTable_ = new QTableWidget(0, 2, this);
    stringTable_->setHorizontalHeaderLabels({tr("Address"), tr("Value")});
    stringTable_->horizontalHeader()->setStretchLastSection(true);
    stringTable_->verticalHeader()->setVisible(false);

    makeDock(tr("Overview"), overviewTable_, Qt::LeftDockWidgetArea);
    makeDock(tr("Control Flow Graph"), cfgWidget_, Qt::RightDockWidgetArea);
    makeDock(tr("Hex View"), hexView_, Qt::BottomDockWidgetArea);
    makeDock(tr("Report"), reportView_, Qt::BottomDockWidgetArea);
    makeDock(tr("Sections"), sectionTable_, Qt::LeftDockWidgetArea);
    makeDock(tr("Imports"), importTable_, Qt::BottomDockWidgetArea);
    makeDock(tr("Strings"), stringTable_, Qt::BottomDockWidgetArea);

    tabifyDockWidget(findChild<QDockWidget*>(tr("Hex View")),
                     findChild<QDockWidget*>(tr("Report")));
    tabifyDockWidget(findChild<QDockWidget*>(tr("Imports")),
                     findChild<QDockWidget*>(tr("Strings")));
}

void MainWindow::buildMenus() {
    QMenu* fileMenu = menuBar()->addMenu(tr("&File"));
    QAction* openAct = fileMenu->addAction(tr("&Open Binary..."), this,
        &MainWindow::onOpen, QKeySequence::Open);
    fileMenu->addAction(tr("Export &Report..."), this, &MainWindow::onExportReport);
    fileMenu->addAction(tr("Export C&FG (DOT)..."), this, &MainWindow::onExportDOT);
    fileMenu->addSeparator();
    fileMenu->addAction(tr("&Quit"), qApp, &QApplication::quit, QKeySequence::Quit);

    QMenu* viewMenu = menuBar()->addMenu(tr("&View"));
    viewMenu->addAction(tr("Fit Graph"), cfgWidget_, &CFGWidget::fitToView);

    QToolBar* tb = addToolBar(tr("Main"));
    tb->addAction(openAct);
    tb->addAction(tr("Export"), this, &MainWindow::onExportReport);

    (void)openAct;
}

void MainWindow::onOpen() {
    QString path = QFileDialog::getOpenFileName(this, tr("Open Binary"),
        QString(), tr("Binaries (*.so *.exe *.dll *.bin *);;All files (*)"));
    if (!path.isEmpty()) openFile(path);
}

void MainWindow::openFile(const QString& path) {
    currentPath_ = path;
    setWindowTitle(tr("Cherry — %1").arg(path));
    statusBar()->showMessage(tr("Analyzing %1 ...").arg(path));

    // Load raw bytes into the hex view immediately.
    QFile f(path);
    if (f.open(QIODevice::ReadOnly)) {
        hexView_->setData(f.readAll(), 0);
    }

    QMetaObject::invokeMethod(worker_, "run", Qt::QueuedConnection,
        Q_ARG(QString, path), Q_ARG(qulonglong, 0));
}

void MainWindow::onAnalysisReport(const QString& text) {
    reportView_->setPlainText(text);
    // Re-run a synchronous analysis to populate tables (cheap for typical binaries).
    try {
        auto bin = bin::Binary::load(currentPath_.toStdString());
        auto rep = analysis::analyze(*bin);
        currentReport_ = rep;
        hasReport_ = true;
        populateOverview();
    } catch (...) { /* report text already shown */ }
}

void MainWindow::populateOverview() {
    const auto& r = currentReport_;
    auto setRow = [&](QTableWidget* t, int row, const QString& a, const QString& b) {
        t->setItem(row, 0, new QTableWidgetItem(a));
        t->setItem(row, 1, new QTableWidgetItem(b));
    };

    overviewTable_->setRowCount(8);
    setRow(overviewTable_, 0, tr("Format"), QString::fromStdString(r.formatName));
    setRow(overviewTable_, 1, tr("Machine"), QString::fromStdString(r.machineName));
    setRow(overviewTable_, 2, tr("Entry"), QString("%1").arg(r.entry, 0, 16));
    setRow(overviewTable_, 3, tr("Sections"), QString::number(r.sections.size()));
    setRow(overviewTable_, 4, tr("Imports"), QString::number(r.imports.size()));
    setRow(overviewTable_, 5, tr("Exports"), QString::number(r.exports.size()));
    setRow(overviewTable_, 6, tr("Strings"), QString::number(r.strings.size()));
    setRow(overviewTable_, 7, tr("Indicators"), QString::number(r.indicators.size()));

    sectionTable_->setRowCount((int)r.sections.size());
    for (int i = 0; i < (int)r.sections.size(); ++i) {
        const auto& s = r.sections[i];
        double e = 0; for (const auto& [n, v] : r.sectionEntropy) if (n == s.name) { e = v; break; }
        sectionTable_->setItem(i, 0, new QTableWidgetItem(QString::fromStdString(s.name)));
        sectionTable_->setItem(i, 1, new QTableWidgetItem(QString("%1").arg(s.virtualAddress, 0, 16)));
        sectionTable_->setItem(i, 2, new QTableWidgetItem(QString::number(s.rawSize)));
        sectionTable_->setItem(i, 3, new QTableWidgetItem(QString::number(e, 'f', 3)));
        sectionTable_->setItem(i, 4, new QTableWidgetItem(
            (s.executable ? "X" : "") + QString(s.writable ? "W" : "") + (s.readable ? "R" : "")));
    }

    importTable_->setRowCount((int)r.imports.size());
    for (int i = 0; i < (int)r.imports.size(); ++i) {
        const auto& im = r.imports[i];
        importTable_->setItem(i, 0, new QTableWidgetItem(QString::fromStdString(im.library)));
        importTable_->setItem(i, 1, new QTableWidgetItem(QString::fromStdString(im.name)));
        importTable_->setItem(i, 2, new QTableWidgetItem(QString("%1").arg(im.address, 0, 16)));
    }

    stringTable_->setRowCount((int)r.strings.size());
    for (int i = 0; i < (int)r.strings.size(); ++i) {
        const auto& s = r.strings[i];
        stringTable_->setItem(i, 0, new QTableWidgetItem(QString("%1").arg(s.address, 0, 16)));
        stringTable_->setItem(i, 1, new QTableWidgetItem(QString::fromStdString(s.value)));
    }
}

void MainWindow::onFunctionReady(const cherry::cfg::Function& fn) {
    currentFunction_ = fn;
    cfgWidget_->setFunction(fn);

    // Fill the disassembly view with all function instructions.
    std::vector<disasm::Instruction> all;
    for (const auto& b : fn.blocks)
        for (const auto& i : b.insns) all.push_back(i);
    std::sort(all.begin(), all.end(),
              [](const auto& a, const auto& b) { return a.address < b.address; });
    disasmView_->setInstructions(all);
}

void MainWindow::onBlockSelected(qulonglong start) {
    const auto* blk = currentFunction_.blockAt(start);
    if (blk && !blk->insns.empty())
        disasmView_->highlightAddress(blk->insns.front().address);
}

void MainWindow::onExportReport() {
    if (!hasReport_) return;
    QString path = QFileDialog::getSaveFileName(this, tr("Export Report"),
        "cherry-report.md", tr("Markdown (*.md);;JSON (*.json)"));
    if (path.isEmpty()) return;
    QFile f(path);
    if (f.open(QIODevice::WriteOnly | QIODevice::Text)) {
        QString content = path.endsWith(".json")
            ? QString::fromStdString(report::toJson(currentReport_))
            : QString::fromStdString(report::toMarkdown(currentReport_));
        f.write(content.toUtf8());
    }
}

void MainWindow::onExportDOT() {
    QString path = QFileDialog::getSaveFileName(this, tr("Export CFG"),
        "cherry-cfg.dot", tr("Graphviz (*.dot)"));
    if (!path.isEmpty()) cfgWidget_->exportDOT(path);
}

void MainWindow::onError(const QString& msg) {
    QMessageBox::critical(this, tr("Cherry"), msg);
    statusBar()->showMessage(tr("Error: %1").arg(msg));
}

void MainWindow::dragEnterEvent(QDragEnterEvent* e) {
    if (e->mimeData()->hasUrls()) e->acceptProposedAction();
}

void MainWindow::dropEvent(QDropEvent* e) {
    const auto urls = e->mimeData()->urls();
    if (!urls.isEmpty()) openFile(urls.first().toLocalFile());
}

} // namespace cherry::gui
