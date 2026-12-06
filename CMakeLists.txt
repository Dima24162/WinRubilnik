cmake_minimum_required(VERSION 3.20)
project(WinRubilnik LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    add_compile_options(/utf-8 /W4 /EHsc)
    add_compile_definitions(_UNICODE UNICODE NOMINMAX WIN32_LEAN_AND_MEAN)
endif()

add_library(WinRubilnikCore STATIC
    src/RubilnikCore/TargetDomains.cpp
    src/RubilnikCore/TunnelWatch.cpp
    src/RubilnikCore/NetworkGuard.cpp
    src/RubilnikCore/WfpController.cpp
    src/RubilnikCore/ProcessManager.cpp
    src/RubilnikCore/DaemonProtocol.cpp
    src/RubilnikCore/SystemInstaller.cpp
)

target_include_directories(WinRubilnikCore PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src/RubilnikCore
)

target_link_libraries(WinRubilnikCore PUBLIC
    ws2_32
    iphlpapi
    fwpuclnt
    winhttp
    wtsapi32
    advapi32
    shell32
    rpcrt4
)

add_executable(winrubilnik-daemon
    src/RubilnikDaemon/main.cpp
)
target_link_libraries(winrubilnik-daemon PRIVATE WinRubilnikCore)

add_executable(winrubilnik-cli
    src/RubilnikCLI/main.cpp
)
target_link_libraries(winrubilnik-cli PRIVATE WinRubilnikCore)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/RubilnikTests/main.cpp")
    add_executable(winrubilnik-tests
        tests/RubilnikTests/main.cpp
    )
    target_link_libraries(winrubilnik-tests PRIVATE WinRubilnikCore)
endif()
