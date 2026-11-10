cmake_minimum_required(VERSION 3.22.1)
project(windowspy_native)

add_library(native_probes SHARED
        native_probes.cpp
)

find_library(log-lib log)
target_link_libraries(native_probes ${log-lib})
