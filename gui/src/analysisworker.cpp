// Cherry GUI - Analysis worker implementation.
#include "analysisworker.h"
#include "cherry/report/report.h"
#include <exception>

namespace cherry::gui {

void AnalysisWorker::run(const QString& path, qulonglong cfgAddr) {
    try {
        emit progress(tr("Loading binary..."));
        auto bin = bin::Binary::load(path.toStdString());

        emit progress(tr("Running static analysis..."));
        auto rep = analysis::analyze(*bin);

        emit progress(tr("Building control-flow graph..."));
        disasm::Arch arch = (bin->machine() == bin::Machine::X64 ||
                             bin->machine() == bin::Machine::ARM64)
                                ? disasm::Arch::X64 : disasm::Arch::X86;
        cfg::CFGBuilder cb(*bin, arch);
        u64 addr = cfgAddr ? cfgAddr : bin->entryPoint();
        cfg::Function fn = cb.build(addr);

        emit reportReady(QString::fromStdString(report::toText(rep)));
        emit functionReady(fn);
        emit finished();
    } catch (const std::exception& e) {
        emit error(QString::fromUtf8(e.what()));
    }
}

} // namespace cherry::gui
