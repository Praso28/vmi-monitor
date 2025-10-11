cmake_minimum_required(VERSION 3.10)
project(vmi_monitor)

# Find LibVMI package
find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBVMI REQUIRED libvmi)

# Add include directories
include_directories(${LIBVMI_INCLUDE_DIRS})

# Set source files
set(SOURCE_FILES
    src/vmi_monitor.c
    src/process_monitor.c
    src/syscall_monitor.c
    src/rootkit_detector.c
    src/process_hollowing_detector.c
    src/config.c
    src/kernel_symbols.c
)

# Create executable
add_executable(vmi_monitor ${SOURCE_FILES})

# Link libraries
target_link_libraries(vmi_monitor ${LIBVMI_LIBRARIES})

# Install target
install(TARGETS vmi_monitor DESTINATION bin)