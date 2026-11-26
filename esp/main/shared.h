/* Shared structures for esp implementation of CANguard.
   Copyright (c) 2026 bellrise */

#ifndef SHARED_H
# define SHARED_H 1

# include <canguard.h>
# include <esp_twai.h>
# include <freertos/FreeRTOS.h>
# include <freertos/queue.h>
# include <freertos/semphr.h>
# include <stddef.h>
# include <stdint.h>

# define CAN_SPEED 250000
# define BRS_SPEED 250000

# define SLOT_FREE 0
# define SLOT_LINK 1

struct canguard_slot_info
{
        uint32_t peer_base;
        uint64_t connected_since;
        uint32_t rx_frames;
        uint32_t tx_frames;
};

struct canguard_interface
{
        struct program *program;
        struct canguard_node node;
        struct canguard_session sessions[15];
        int slots[15];
        struct canguard_slot_info info[15];
};

struct program
{
        SemaphoreHandle_t event_ready;
        QueueHandle_t button_event_queue;
        uint64_t last_button_press;
        int can_recv_queue_depth;
        QueueHandle_t can_recv_queue;
        int canguard_recv_queue_depth;
        QueueHandle_t canguard_recv_queue[16];
        twai_node_handle_t can_iface;
        struct canguard_interface canguard_iface;
};

struct can_frame
{
        uint32_t id;
        uint32_t len;
        uint8_t msg[64];
};

/* button.c */
int setup_action_button(struct program *self, int gpio_pin);
void handle_action_button_press(struct program *self);

/* can.c */
int setup_can_bus(struct program *self);
void handle_can_frame(struct program *self);
/* Wait up to TX_TIMEOUT for driver completion; success is not delivery ACK. */
int canfd_raw_send(struct program *self, struct can_frame *frame);
int canfd_raw_recv(struct program *self, struct can_frame *frame,
                   int timeout_ms);

/* canguard.c */
int canguard_keyshare(struct canguard_interface *iface, uint32_t peer);
int setup_canguard(struct canguard_interface *iface, struct program *program,
                   uint32_t base_addr);
int canguard_send(struct canguard_interface *iface, struct can_frame *frame);
/* Receive authenticated plaintext from a peer base or full address.
   Returns 0 or an ESP error; timeout_ms is -1 for forever, 0 for polling.
   On success frame.id is the peer's full address; frame.len includes padding.
   On error the output frame is unchanged. */
int canguard_recv_from(struct canguard_interface *iface,
                       struct can_frame *frame, uint32_t peer, int timeout_ms);
/* Poll all data ports: 1 for authenticated plaintext, 0 if none is available.
   Invalid frames are discarded. Output fields follow canguard_recv_from. */
int canguard_recv_any(struct canguard_interface *iface,
                      struct can_frame *frame);
void canguard_consume_control_message(struct program *self);

/* cli.c: input and all commands run in app_main, alongside CANguard. */
int cli_init(void);
void cli_poll(struct program *self);

/* Operate on an exact local port, avoiding ambiguous peer lookups. */
int canguard_send_on_port(struct canguard_interface *self, unsigned port,
                          struct can_frame *frame);
int canguard_disconnect(struct canguard_interface *self, unsigned port);
int canguard_reconnect(struct canguard_interface *self, unsigned port);

/* hkdf.c */
int hmac_blake2s(uint8_t *out, size_t outlen, uint8_t *key, size_t keylen,
                 uint8_t *text, size_t textlen);
int hkdf_hmac_blake2s(uint8_t *out, size_t outlen, uint8_t *key, size_t keylen,
                      uint8_t *salt, size_t saltlen, uint8_t *info,
                      size_t infolen);

#endif /* SHARED_H */
