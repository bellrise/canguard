#ifndef CAN_H
#define CAN_H

#include <stddef.h>
#include <stdint.h>

struct can_status
{
        uint32_t nominal_rate;
        uint32_t data_rate;
        uint32_t uart_rate;
        uint32_t tx_frames;
        uint32_t rx_frames;
        uint32_t rx_dropped;
        uint32_t crc_errors;
};

/* Snapshot transport configuration and counters; no delivery acknowledgement.
 */
void can_get_status(struct can_status *status);

/* Initialize UART0 and its receive queue once, before configuring the module.
 */
void can_init(void);
/* Request fixed 250k/250k rates after the module has had time to boot. */
void can_configure(void);
/* Submit an extended CAN-FD frame; UART completion is not CAN delivery. */
void can_send(uint32_t id, const uint8_t *data, size_t len);
/* Drain UART in the foreground. Deliver CRC-checked extended FD data frames
   to on_frame; its payload is valid only during the call, time is in us. */
void can_poll(void (*on_frame)(uint32_t, const uint8_t *, size_t, uint64_t));

#endif
