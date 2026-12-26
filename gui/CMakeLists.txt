# Cherry GUI - Wireshark-like Qt6 interface with OpenGL CFG rendering.
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
set(CMAKE_AUTOUIC ON)

set(CHERRY_GUI_SRC
    src/main.cpp
    src/mainwindow.cpp
    src/hexview.cpp
    src/disasmview.cpp
    src/cfgwidget.cpp
    src/analysisworker.cpp)

set(CHERRY_GUI_HDR
    include/mainwindow.h
    include/hexview.h
    include/disasmview.h
    include/cfgwidget.h
    include/analysisworker.h)

add_executable(cherry-gui ${CHERRY_GUI_SRC} ${CHERRY_GUI_HDR})

target_include_directories(cherry-gui PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include)

target_link_libraries(cherry-gui PRIVATE
    cherry_core
    Qt6::Widgets
    Qt6::OpenGL
    Qt6::OpenGLWidgets
    OpenGL::GL)

# Ship GLSL shaders alongside the binary.
add_custom_command(TARGET cherry-gui POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_directory
        ${CMAKE_CURRENT_SOURCE_DIR}/resources/shaders
        $<TARGET_FILE_DIR:cherry-gui>/shaders)

install(TARGETS cherry-gui RUNTIME DESTINATION bin)
