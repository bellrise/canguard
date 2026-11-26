#ifndef PICO_CANGUARD_H
#define PICO_CANGUARD_H

#include <stddef.h>
#include <stdint.h>

#define CANGUARD_PORTS 15

#define CANGUARD_NODE_ADDR 0x15000020u

struct canguard_status
{
        const char *state;
        const char *last_result;
        uint32_t local_addr;
        uint32_t peer_addr;
        uint32_t attempts;
        uint32_t completed;
        uint64_t connected_since;
        uint32_t rx_frames;
        uint32_t tx_frames;
        uint32_t peer_base;
};

/* Snapshot local progress; the module does not acknowledge CAN delivery. */
void canguard_get_status(unsigned port, struct canguard_status *status);

/* Generate a fresh node identity for this boot. No persistent keys. */
void canguard_init(void);
/* Allocate the lowest free port towards a valid peer base; zero on start, -1 on
   error. Timestamps are monotonic microseconds. */
int canguard_connect(uint32_t base, uint64_t now);
/* Reuse the selected port's peer, including after a disconnect or timeout. */
int canguard_reconnect(unsigned port, uint64_t now);
/* Send 1-60 bytes via a ready local port; zero on submission, -1 on error. */
int canguard_send(unsigned port, const uint8_t *data, size_t len);

/* Submit LINKSTOP and clear a negotiated local port; -1 if unavailable. */
int canguard_disconnect(unsigned port);

/* Accept incoming KEYSHAREs, verify confirmations and decrypt session data.
   Consume extended CAN-FD data frames; unrelated frames are ignored. */
void canguard_receive(uint32_t id, const uint8_t *data, size_t len,
                      uint64_t now);
/* Advance timeouts and paced sends from the foreground loop. */
void canguard_poll(uint64_t now);

/* Platform hooks. Send submits to the UART bridge, not a CAN delivery ACK. */
void canguard_send_frame(uint32_t id, const uint8_t *data, size_t len);
void canguard_random_bytes(uint8_t *data, size_t len);

#endif
