// Cherry GUI - OpenGL CFG renderer implementation.
#include "cfgwidget.h"
#include <QWheelEvent>
#include <QMouseEvent>
#include <QFile>
#include <QTextStream>
#include <QVector2D>
#include <cmath>
#include <algorithm>
#include <map>

namespace cherry::gui {

namespace {
// Layered Sugiyama-ish layout: assign blocks to layers by BFS depth, then order.
struct LayoutEntry { int layer; int order; };
}

CFGWidget::CFGWidget(QWidget* parent) : QOpenGLWidget(parent) {
    setFocusPolicy(Qt::StrongFocus);
    connect(&animTimer_, &QTimer::timeout, this, [this]() {
        time_ += 0.05f;
        update();
    });
    animTimer_.start(16); // ~60 FPS for selection pulse
}

CFGWidget::~CFGWidget() {
    makeCurrent();
    vbo_.destroy();
    vao_.destroy();
    doneCurrent();
}

void CFGWidget::initializeGL() {
    initializeOpenGLFunctions();
    glClearColor(0.09f, 0.10f, 0.12f, 1.0f);

    program_.addShaderFromSourceFile(QOpenGLShader::Vertex, ":/shaders/cfg.vert");
    program_.addShaderFromSourceFile(QOpenGLShader::Fragment, ":/shaders/cfg.frag");
    // Fall back to filesystem shaders if resources are not embedded.
    if (!program_.link()) {
        program_.removeAllShaders();
        program_.addShaderFromSourceFile(QOpenGLShader::Vertex, "shaders/cfg.vert");
        program_.addShaderFromSourceFile(QOpenGLShader::Fragment, "shaders/cfg.frag");
        program_.link();
    }

    vao_.create();
    vbo_.create();

    vao_.bind();
    vbo_.bind();
    // interleaved layout: x y r g b a shape  (7 floats per vertex)
    const int stride = 7 * sizeof(float);
    program_.bind();
    program_.enableAttributeArray(0);
    program_.setAttributeBuffer(0, GL_FLOAT, 0, 2, stride);
    program_.enableAttributeArray(1);
    program_.setAttributeBuffer(1, GL_FLOAT, 2 * sizeof(float), 4, stride);
    program_.enableAttributeArray(2);
    program_.setAttributeBuffer(2, GL_FLOAT, 6 * sizeof(float), 1, stride);
    program_.release();
    vbo_.release();
    vao_.release();
}

void CFGWidget::resizeGL(int w, int h) {
    projection_.setToIdentity();
    float aspect = (h == 0) ? 1.0f : (float)w / (float)h;
    projection_.ortho(-aspect, aspect, -1.0f, 1.0f, -1.0f, 1.0f);
}

void CFGWidget::setFunction(const cfg::Function& fn) {
    fn_ = fn;
    hasGraph_ = true;
    layoutGraph();
    uploadGeometry();
    fitToView();
    update();
}

void CFGWidget::clearGraph() {
    nodes_.clear();
    vertices_.clear();
    hasGraph_ = false;
    update();
}

void CFGWidget::layoutGraph() {
    nodes_.clear();
    if (fn_.blocks.empty()) return;

    // BFS layers from the entry block.
    std::map<u64, int> layer;
    std::vector<u64> queue;
    u64 entry = fn_.blocks.front().start;
    layer[entry] = 0;
    queue.push_back(entry);
    for (std::size_t qi = 0; qi < queue.size(); ++qi) {
        u64 cur = queue[qi];
        const cfg::BasicBlock* b = nullptr;
        for (const auto& bb : fn_.blocks) if (bb.start == cur) { b = &bb; break; }
        if (!b) continue;
        for (const auto& [succ, kind] : b->succs) {
            (void)kind;
            if (!layer.count(succ)) {
                layer[succ] = layer[cur] + 1;
                queue.push_back(succ);
            }
        }
    }
    // Any unvisited block gets its own layer.
    for (const auto& b : fn_.blocks)
        if (!layer.count(b.start)) layer[b.start] = (int)layer.size();

    // Group by layer and order within layer.
    int maxLayer = 0;
    for (auto& [a, l] : layer) maxLayer = std::max(maxLayer, l);
    std::vector<int> count(maxLayer + 1, 0);
    for (const auto& b : fn_.blocks) {
        int l = layer[b.start];
        GfxNode n;
        n.kind = (b.start == entry) ? 2 : 1;
        if (b.start == selected_) n.kind = 3;
        n.blockStart = b.start;
        n.size = QPointF(0.16, 0.10);
        // Position: x = layer (horizontal flow), y = order within layer.
        double x = -1.0 + 2.2 * ((maxLayer == 0) ? 0.5 : (double)l / maxLayer);
        double y = 0.6 - 0.35 * count[l];
        n.pos = QPointF(x, y);
        count[l]++;
        nodes_.push_back(n);
    }
}

void CFGWidget::uploadGeometry() {
    vertices_.clear();
    auto pushVertex = [&](float x, float y, float r, float g, float b, float a, float shape) {
        vertices_.insert(vertices_.end(), {x, y, r, g, b, a, shape});
    };

    // Edges first (as thin quads / lines) -> use GL_LINES via degenerate triangles.
    for (const auto& n : nodes_) {
        const cfg::BasicBlock* blk = nullptr;
        for (const auto& b : fn_.blocks) if (b.start == n.blockStart) { blk = &b; break; }
        if (!blk) continue;
        for (const auto& [succ, kind] : blk->succs) {
            QPointF targetPos;
            bool found = false;
            for (const auto& m : nodes_) if (m.blockStart == succ) { targetPos = m.pos; found = true; break; }
            if (!found) continue;
            float r = 0.4f, g = 0.4f, bl = 0.45f;
            if (kind == cfg::BasicBlock::Edge::CondTrue) { r = 0.2f; g = 0.8f; bl = 0.4f; }
            else if (kind == cfg::BasicBlock::Edge::CondFalse) { r = 0.8f; g = 0.3f; bl = 0.3f; }
            // Draw as a two-vertex line (rendered via GL_LINES in paintGL pass 1).
            pushVertex((float)n.pos.x(), (float)n.pos.y(), r, g, bl, 1.0f, 0.0f);
            pushVertex((float)targetPos.x(), (float)targetPos.y(), r, g, bl, 1.0f, 0.0f);
        }
    }
    std::size_t lineVerts = vertices_.size() / 7;

    // Node quads (two triangles each) in pass 2.
    for (const auto& n : nodes_) {
        float x0 = (float)(n.pos.x() - n.size.x()), x1 = (float)(n.pos.x() + n.size.x());
        float y0 = (float)(n.pos.y() - n.size.y()), y1 = (float)(n.pos.y() + n.size.y());
        float r, g, b;
        if (n.kind == 2) { r = 0.13f; g = 0.45f; b = 0.28f; }
        else if (n.kind == 3) { r = 0.55f; g = 0.34f; b = 0.10f; }
        else { r = 0.20f; g = 0.22f; b = 0.28f; }
        float shape = (float)n.kind;
        // tri 1
        pushVertex(x0, y0, r, g, b, 1.0f, shape);
        pushVertex(x1, y0, r, g, b, 1.0f, shape);
        pushVertex(x1, y1, r, g, b, 1.0f, shape);
        // tri 2
        pushVertex(x0, y0, r, g, b, 1.0f, shape);
        pushVertex(x1, y1, r, g, b, 1.0f, shape);
        pushVertex(x0, y1, r, g, b, 1.0f, shape);
    }

    vao_.bind();
    vbo_.bind();
    vbo_.allocate(vertices_.data(), (int)(vertices_.size() * sizeof(float)));
    vbo_.release();
    vao_.release();

    // Stash the line vertex count for paintGL.
    lineVertexCount_ = (int)lineVerts;
}

void CFGWidget::paintGL() {
    glClear(GL_COLOR_BUFFER_BIT | GL_DEPTH_BUFFER_BIT);
    if (!hasGraph_ || vertices_.empty()) return;

    program_.bind();
    program_.setUniformValue("uProjection", projection_);

    view_.setToIdentity();
    view_.scale(zoom_, zoom_, 1.0f);
    view_.translate((float)pan_.x(), (float)pan_.y(), 0.0f);
    program_.setUniformValue("uView", view_);
    program_.setUniformValue("uZoom", zoom_);
    program_.setUniformValue("uTime", time_);

    vao_.bind();

    // Pass 1: edges as lines.
    glDrawArrays(GL_LINES, 0, lineVertexCount_);
    // Pass 2: nodes as triangles.
    glDrawArrays(GL_TRIANGLES, lineVertexCount_,
                 (GLsizei)(vertices_.size() / 7 - (std::size_t)lineVertexCount_));

    vao_.release();
    program_.release();
}

void CFGWidget::fitToView() {
    if (nodes_.empty()) return;
    double minX = 1e9, maxX = -1e9, minY = 1e9, maxY = -1e9;
    for (const auto& n : nodes_) {
        minX = std::min(minX, n.pos.x()); maxX = std::max(maxX, n.pos.x());
        minY = std::min(minY, n.pos.y()); maxY = std::max(maxY, n.pos.y());
    }
    double cx = (minX + maxX) / 2, cy = (minY + maxY) / 2;
    double spanX = std::max(0.2, maxX - minX), spanY = std::max(0.2, maxY - minY);
    zoom_ = (float)std::min(1.8 / spanX, 1.8 / spanY);
    pan_ = QPointF(-cx * zoom_, -cy * zoom_);
    update();
}

QPointF CFGWidget::graphToScreen(const QPointF& g) const {
    return QPointF((g.x() * zoom_ + pan_.x()) * width() / 2 + width() / 2,
                   height() / 2 - (g.y() * zoom_ + pan_.y()) * height() / 2);
}

QPointF CFGWidget::screenToGraph(const QPointF& s) const {
    double nx = (s.x() - width() / 2) * 2.0 / width();
    double ny = (height() / 2 - s.y()) * 2.0 / height();
    return QPointF((nx - pan_.x()) / zoom_, (ny - pan_.y()) / zoom_);
}

u64 CFGWidget::hitTest(const QPointF& screen) const {
    QPointF g = screenToGraph(screen);
    for (const auto& n : nodes_) {
        if (std::abs(g.x() - n.pos.x()) <= n.size.x() &&
            std::abs(g.y() - n.pos.y()) <= n.size.y())
            return n.blockStart;
    }
    return 0;
}

void CFGWidget::wheelEvent(QWheelEvent* e) {
    float factor = (e->angleDelta().y() > 0) ? 1.15f : 1.0f / 1.15f;
    zoom_ *= factor;
    update();
}

void CFGWidget::mousePressEvent(QMouseEvent* e) {
    lastMouse_ = e->pos();
    if (e->button() == Qt::LeftButton) {
        u64 hit = hitTest(e->pos());
        if (hit) selectBlock(hit);
    } else {
        panning_ = true;
    }
}

void CFGWidget::mouseMoveEvent(QMouseEvent* e) {
    QPointF d = e->pos() - lastMouse_;
    lastMouse_ = e->pos();
    if (panning_) {
        pan_ += QPointF(2.0 * d.x() / width(), -2.0 * d.y() / height());
        update();
    }
}

void CFGWidget::mouseReleaseEvent(QMouseEvent*) { panning_ = false; }

void CFGWidget::mouseDoubleClickEvent(QMouseEvent*) { fitToView(); }

void CFGWidget::selectBlock(u64 start) {
    selected_ = start;
    layoutGraph();
    uploadGeometry();
    update();
    emit blockSelected(start);
}

void CFGWidget::exportDOT(const QString& path) {
    QFile f(path);
    if (f.open(QIODevice::WriteOnly | QIODevice::Text)) {
        QTextStream ts(&f);
        ts << QString::fromStdString(fn_.toDOT(true));
    }
}

} // namespace cherry::gui
