// Cherry GUI - application entry point.
#include <QApplication>
#include <QSurfaceFormat>
#include "mainwindow.h"

int main(int argc, char** argv) {
    // Request a modern OpenGL core profile for the CFG shader pipeline.
    QSurfaceFormat fmt;
    fmt.setVersion(3, 3);
    fmt.setProfile(QSurfaceFormat::CoreProfile);
    fmt.setDepthBufferSize(24);
    fmt.setSamples(4);
    QSurfaceFormat::setDefaultFormat(fmt);

    QApplication app(argc, argv);
    app.setApplicationName("Cherry");
    app.setOrganizationName("Cherry RE");

    cherry::gui::MainWindow win;
    win.show();

    // Optional: pass a binary path on the command line.
    if (argc > 1) win.openFile(QString::fromLocal8Bit(argv[1]));

    return app.exec();
}
