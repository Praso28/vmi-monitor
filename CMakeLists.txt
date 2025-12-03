cmake_minimum_required(VERSION 3.10)
project(vmi_monitor C)

# Set C standard
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Compiler flags
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -O2")
set(CMAKE_C_FLAGS_DEBUG "${CMAKE_C_FLAGS_DEBUG} -g -DDEBUG")

# Find LibVMI package
find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBVMI REQUIRED libvmi)

# Add include directories
include_directories(
    ${LIBVMI_INCLUDE_DIRS}
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/src/core
    ${CMAKE_SOURCE_DIR}/src/features
)

# Core VMI engine library
set(VMI_ENGINE_SOURCES
    src/core/vmi_engine.c
)

# Feature extraction library
set(FEATURE_SOURCES
    src/features/feature_extraction.c
)

# Main monitor sources
set(MONITOR_SOURCES
    src/vmi_monitor.c
    src/process_monitor.c
    src/syscall_monitor.c
    src/rootkit_detector.c
    src/process_hollowing_detector.c
    src/config.c
    src/kernel_symbols.c
)

# Create static libraries
add_library(vmi_engine STATIC ${VMI_ENGINE_SOURCES})
target_link_libraries(vmi_engine ${LIBVMI_LIBRARIES})

add_library(feature_extraction STATIC ${FEATURE_SOURCES})
target_link_libraries(feature_extraction vmi_engine m)

# Create main executable
add_executable(vmi_monitor ${MONITOR_SOURCES})
target_link_libraries(vmi_monitor ${LIBVMI_LIBRARIES})

# Create feature extraction tool
add_executable(vmi_feature_extractor
    src/tools/feature_extractor_main.c
)
target_link_libraries(vmi_feature_extractor vmi_engine feature_extraction ${LIBVMI_LIBRARIES} m)

# Install targets
install(TARGETS vmi_monitor vmi_feature_extractor DESTINATION bin)
install(TARGETS vmi_engine feature_extraction DESTINATION lib)