# Basic helper for using esp-idf.py
# Copyright (c) 2026 bellrise

all: main/esp.key
	idf.py build

flash: | build
	idf.py flash

monitor: | build flash
	idf.py monitor

main/esp.key:
	dd "if=/dev/random" "of=$@" bs=32 count=1
