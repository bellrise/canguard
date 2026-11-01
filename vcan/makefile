# Compilation rules for vcan
# Copyright (c) 2026 bellrise

CFLAGS := -Wall -I../include/

sources := $(wildcard *.c)
objects := $(patsubst %.c,%.o,$(sources))


all: vcan

vcan: $(objects)
	$(CC) $(CFLAGS) -o $@ $^

%.o: %.c
	$(CC) -c $(CFLAGS) -o $@ $<

compile_flags.txt:
	echo $(CFLAGS) | tr ' ' '\n' > $@
