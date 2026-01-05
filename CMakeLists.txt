cmake_minimum_required(VERSION 3.15)
set(CMAKE_C_COMPILER "/usr/bin/gcc-14")
set(CMAKE_CXX_COMPILER "/usr/bin/g++-14")
project(MyPcap_project)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED True)

# Find libpcap
find_path(PCAP_INCLUDE_DIR pcap/pcap.h)
find_library(PCAP_LIBRARY pcap)
if(NOT PCAP_INCLUDE_DIR OR NOT PCAP_LIBRARY)
    message(FATAL_ERROR "libpcap not found")
endif()

# Library
add_library(MyPcap STATIC src/mypcap.cpp)
target_include_directories(MyPcap PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include PRIVATE ${PCAP_INCLUDE_DIR})
target_link_libraries(MyPcap PUBLIC ${PCAP_LIBRARY})

# Executables
add_executable(pcap-read-all src/pcap-read-all.cpp)
target_include_directories(pcap-read-all PRIVATE ${PCAP_INCLUDE_DIR})
target_link_libraries(pcap-read-all PRIVATE MyPcap)

add_executable(pcap-time-split src/pcap-time-split.cpp)
target_include_directories(pcap-time-split PRIVATE ${PCAP_INCLUDE_DIR})
target_link_libraries(pcap-time-split PRIVATE MyPcap)

add_executable(pcap-pckt-split src/pcap-pckt-split.cpp)
target_include_directories(pcap-pckt-split PRIVATE ${PCAP_INCLUDE_DIR})
target_link_libraries(pcap-pckt-split PRIVATE MyPcap)