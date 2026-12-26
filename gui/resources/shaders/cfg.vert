#version 330 core
// Cherry CFG graph - vertex shader.
// Transforms normalized graph coordinates into clip space and passes the
// per-node style attributes (color, border) to the fragment shader.

layout(location = 0) in vec2 aPos;      // node/edge position in graph space
layout(location = 1) in vec4 aColor;    // RGBA fill
layout(location = 2) in float aShape;   // 0 = edge, 1 = block, 2 = entry, 3 = selected

uniform mat4 uProjection;
uniform mat4 uView;
uniform float uZoom;

out vec4 vColor;
out float vShape;
out vec2 vLocal;

void main() {
    vec4 world = uView * vec4(aPos, 0.0, 1.0);
    gl_Position = uProjection * world;
    gl_PointSize = 6.0 * uZoom;
    vColor = aColor;
    vShape = aShape;
    vLocal = aPos;
}
