// Cherry GUI - OpenGL control-flow-graph renderer.
#pragma once

#include <QOpenGLWidget>
#include <QOpenGLFunctions>
#include <QOpenGLShaderProgram>
#include <QOpenGLBuffer>
#include <QOpenGLVertexArrayObject>
#include <QTimer>
#include <QPointF>
#include <QMatrix4x4>
#include <vector>
#include "cherry/cfg/cfg.h"

namespace cherry::gui {

// Laid-out node ready for GPU upload.
struct GfxNode {
    QPointF pos;         // graph-space center
    QPointF size;        // half-extents
    int     kind;        // 0 edge / 1 block / 2 entry / 3 selected
    u64     blockStart;
};

class CFGWidget : public QOpenGLWidget, protected QOpenGLFunctions {
    Q_OBJECT
public:
    explicit CFGWidget(QWidget* parent = nullptr);
    ~CFGWidget() override;

    void setFunction(const cfg::Function& fn);
    void clearGraph();
    void selectBlock(u64 start);
    void fitToView();
    void exportDOT(const QString& path);

signals:
    void blockSelected(qulonglong start);

protected:
    void initializeGL() override;
    void resizeGL(int w, int h) override;
    void paintGL() override;
    void wheelEvent(QWheelEvent* e) override;
    void mousePressEvent(QMouseEvent* e) override;
    void mouseMoveEvent(QMouseEvent* e) override;
    void mouseReleaseEvent(QMouseEvent* e) override;
    void mouseDoubleClickEvent(QMouseEvent* e) override;

private:
    void layoutGraph();
    void uploadGeometry();
    QPointF graphToScreen(const QPointF& g) const;
    QPointF screenToGraph(const QPointF& s) const;
    u64 hitTest(const QPointF& screen) const;

    QOpenGLShaderProgram program_;
    QOpenGLBuffer vbo_{QOpenGLBuffer::VertexBuffer};
    QOpenGLVertexArrayObject vao_;
    QTimer animTimer_;

    std::vector<GfxNode> nodes_;
    std::vector<float>   vertices_;   // interleaved: x y r g b a shape
    int                  lineVertexCount_ = 0;   // vertex count of the edge pass
    cfg::Function        fn_;
    bool                 hasGraph_ = false;

    QMatrix4x4 projection_, view_;
    float zoom_ = 1.0f;
    QPointF pan_{0, 0};
    QPointF lastMouse_;
    bool    panning_ = false;
    u64     selected_ = 0;
    float   time_ = 0.0f;
};

} // namespace cherry::gui
