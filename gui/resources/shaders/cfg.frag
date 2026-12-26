#version 330 core
// Cherry CFG graph - fragment shader.
// Renders nodes with rounded borders and edges with anti-aliased lines.
// Highlights the selected block and tints entry/exit nodes.

in vec4 vColor;
in float vShape;
in vec2 vLocal;

out vec4 FragColor;

uniform float uTime;     // animation clock (pulsing selection)
uniform vec2  uViewport; // viewport size in pixels (for AA width)

// Rounded-box distance for node shapes.
float roundedBox(vec2 p, vec2 b, float r) {
    vec2 q = abs(p) - b + r;
    return length(max(q, 0.0)) + min(max(q.x, q.y), 0.0) - r;
}

void main() {
    vec4 color = vColor;

    if (vShape >= 0.5 && vShape < 3.5) {
        // Block node: draw a rounded rect with a darker border.
        vec2 halfSize = vec2(0.9, 0.55);
        float d = roundedBox(vLocal, halfSize, 0.08);
        float border = fwidth(d) * 1.5;
        float fill = 1.0 - smoothstep(-border, border, d);
        if (fill < 0.02) discard;

        vec3 borderCol = (vShape > 1.5 && vShape < 2.5)
            ? vec3(0.20, 0.85, 0.45)              // entry block
            : vec3(0.12, 0.12, 0.16);
        float edgeBand = smoothstep(0.0, border * 2.0, -d) ;
        vec3 rgb = mix(borderCol, color.rgb, edgeBand);

        // Pulsing glow on the selected block.
        if (vShape > 2.5) {
            float pulse = 0.5 + 0.5 * sin(uTime * 3.0);
            rgb = mix(rgb, vec3(1.0, 0.62, 0.10), 0.25 + 0.15 * pulse);
        }
        color = vec4(rgb, color.a * fill);
    }

    FragColor = color;
}
