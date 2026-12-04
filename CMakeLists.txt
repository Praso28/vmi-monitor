cmake_minimum_required(VERSION 3.16)
project(vmi_monitor VERSION 1.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON) # gmtime_r, sigaction, getopt_long

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

set(VMIMON_WITH_LIBVMI AUTO CACHE STRING "Build the live KVM backend: AUTO, ON or OFF")
set_property(CACHE VMIMON_WITH_LIBVMI PROPERTY STRINGS AUTO ON OFF)
option(VMIMON_SANITIZE "Build with AddressSanitizer and UBSan" OFF)
option(VMIMON_WERROR "Treat warnings as errors" OFF)
option(BUILD_TESTING "Build unit and end-to-end tests" ON)

set(VMIMON_WARNINGS -Wall -Wextra -Wpedantic -Wshadow -Wformat=2 -Wconversion
    -Wno-sign-conversion -Wstrict-prototypes -Wmissing-prototypes)
if(VMIMON_WERROR)
  list(APPEND VMIMON_WARNINGS -Werror)
endif()

if(VMIMON_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all)
  add_link_options(-fsanitize=address,undefined)
endif()
add_compile_options(-D_FORTIFY_SOURCE=2 -fstack-protector-strong)
add_compile_definitions(VMIMON_VERSION="${PROJECT_VERSION}")

# --- Core: pure C, no hypervisor dependency ---------------------------------
add_library(vmimon_core STATIC
  src/core/memsrc.c
  src/core/profile.c
  src/core/findings.c
  src/core/scan_processes.c
  src/core/scan_syscalls.c
  src/backends/snapshot.c)
target_include_directories(vmimon_core PUBLIC src)
target_compile_options(vmimon_core PRIVATE ${VMIMON_WARNINGS})

# --- Optional LibVMI backend --------------------------------------------------
set(VMIMON_HAVE_LIBVMI OFF)
if(NOT VMIMON_WITH_LIBVMI STREQUAL "OFF")
  find_package(PkgConfig)
  if(PKG_CONFIG_FOUND)
    pkg_check_modules(LIBVMI IMPORTED_TARGET libvmi)
  endif()
  if(LIBVMI_FOUND)
    set(VMIMON_HAVE_LIBVMI ON)
  elseif(VMIMON_WITH_LIBVMI STREQUAL "ON")
    message(FATAL_ERROR "VMIMON_WITH_LIBVMI=ON but libvmi was not found by pkg-config")
  endif()
endif()
message(STATUS "vmi-monitor: LibVMI backend ${VMIMON_HAVE_LIBVMI}")

add_executable(vmi-monitor src/cli/main.c)
target_link_libraries(vmi-monitor PRIVATE vmimon_core)
target_compile_options(vmi-monitor PRIVATE ${VMIMON_WARNINGS})
if(VMIMON_HAVE_LIBVMI)
  target_sources(vmi-monitor PRIVATE src/backends/libvmi_backend.c)
  target_compile_definitions(vmi-monitor PRIVATE VMIMON_HAVE_LIBVMI)
  target_link_libraries(vmi-monitor PRIVATE PkgConfig::LIBVMI)
endif()

# --- Synthetic scenario generator --------------------------------------------
add_library(vmimon_scenario STATIC tools/scenario.c)
target_link_libraries(vmimon_scenario PUBLIC vmimon_core)
target_compile_options(vmimon_scenario PRIVATE ${VMIMON_WARNINGS})
add_executable(mkscenario tools/mkscenario.c)
target_link_libraries(mkscenario PRIVATE vmimon_scenario)
target_compile_options(mkscenario PRIVATE ${VMIMON_WARNINGS})

install(TARGETS vmi-monitor RUNTIME DESTINATION bin)

# --- Tests --------------------------------------------------------------------
if(BUILD_TESTING)
  enable_testing()
  add_executable(test_core tests/unit/test_core.c)
  target_link_libraries(test_core PRIVATE vmimon_scenario)
  target_compile_options(test_core PRIVATE ${VMIMON_WARNINGS})
  add_test(NAME unit COMMAND test_core)

  find_package(Python3 COMPONENTS Interpreter)
  if(Python3_FOUND)
    add_test(NAME e2e
      COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_SOURCE_DIR}/tests/e2e.py
              $<TARGET_FILE:vmi-monitor> $<TARGET_FILE:mkscenario>)
    add_test(NAME btf2profile
      COMMAND ${Python3_EXECUTABLE} -I ${CMAKE_SOURCE_DIR}/tests/test_btf2profile.py)
  endif()
endif()
