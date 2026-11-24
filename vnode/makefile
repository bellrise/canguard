# Compilation rules for vnode
# Copyright (c) 2026 bellrise

CFLAGS := -Wall -Os -I../include/ -I../lib/c25519/src/ -I../lib/blake2s/ -I../lib/aes/

sources := $(wildcard *.c) ../lib/c25519/src/c25519.c ../lib/c25519/src/f25519.c \
		   ../lib/blake2s/blake2s.c ../lib/aes/aes.c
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

# Create the vcan0 interface
vcan0:
	if ! ip link show $@ >/dev/null 2>&1; then \
		ip link add vcan0 type vcan; \
	fi
	ip link set vcan0 up
