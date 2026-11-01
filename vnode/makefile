# Compilation rules for vnode
# Copyright (c) 2026 bellrise

CFLAGS := -Wall -I../include/ -I../lib/c25519/src/

sources := $(wildcard *.c) ../lib/c25519/src/c25519.c ../lib/c25519/src/f25519.c
objects := $(patsubst %.c,%.o,$(sources))


all: vnode

vnode: $(objects)
	$(CC) $(CFLAGS) -o $@ $^

%.o: %.c
	$(CC) -c $(CFLAGS) -o $@ $<

clean:
	rm -f $(objects)
	rm -f vnode

.PHONY: compile_flags.txt
compile_flags.txt:
	echo $(CFLAGS) | tr ' ' '\n' > $@
