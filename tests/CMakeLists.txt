# SPDX-FileCopyrightText: 2026 Baris Altuncay
# SPDX-License-Identifier: MIT
add_executable(test_core test_core.cpp)
target_link_libraries(test_core PRIVATE sigupdate_core)
target_compile_definitions(test_core PRIVATE SIGUPDATE_STATIC)
add_test(NAME core COMMAND test_core)

find_package(Python3 COMPONENTS Interpreter)
if(Python3_FOUND)
    add_test(NAME tool COMMAND Python3::Interpreter ${CMAKE_CURRENT_SOURCE_DIR}/test_tool.py $<TARGET_FILE:sigupdate-tool>)
    if(WIN32)
        add_executable(fake_installer fake_installer.cpp)
        add_test(NAME dll COMMAND Python3::Interpreter ${CMAKE_CURRENT_SOURCE_DIR}/test_dll.py
            $<TARGET_FILE:sigupdate> $<TARGET_FILE:sigupdate-tool> $<TARGET_FILE:fake_installer>)
    endif()
endif()
