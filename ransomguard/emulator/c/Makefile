# Build the C emulator / write-path coverage tool.
# Needs: build-essential libssl-dev liburing-dev
CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Wno-unused-parameter -Wno-format-truncation

rg_emulator2: rg_emulator2.c
	$(CC) $(CFLAGS) -o $@ $< -lcrypto -luring

clean:
	rm -f rg_emulator2
