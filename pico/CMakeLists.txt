cmake_minimum_required(VERSION 3.13)

set(PICO_BOARD pico2_w CACHE STRING "Pico board")
if(NOT PICO_SDK_PATH)
    set(PICO_SDK_PATH $ENV{PICO_SDK_PATH})
endif()
include(${PICO_SDK_PATH}/external/pico_sdk_import.cmake)

project(canguard C CXX ASM)
set(CMAKE_C_STANDARD 11)
pico_sdk_init()

add_executable(canguard
    src/main.c
    src/cli.c
    src/can.c
    src/canguard.c
    ../esp/main/hkdf.c
    ../lib/aes/aes.c
    ../lib/blake2s/blake2s.c
    ../lib/c25519/src/c25519.c
    ../lib/c25519/src/f25519.c)
target_include_directories(canguard PRIVATE
    ../include ../lib/aes ../lib/blake2s ../lib/c25519/src)
target_link_libraries(canguard pico_stdlib hardware_uart pico_rand)
pico_enable_stdio_uart(canguard 0)
pico_enable_stdio_usb(canguard 1)
pico_add_extra_outputs(canguard)
