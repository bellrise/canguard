/* Receive & construct CAN frames.
   Copyright (c) 2026 bellrise */

#include "shared.h"
#include <errno.h>
#include <esp_log.h>
#include <esp_twai.h>
#include <esp_twai_onchip.h>
#include <string.h>

#define TAG        "can"
#define PIN_CAN_TX 0
#define PIN_CAN_RX 1
#define CAN_SPEED  250'000

static inline int dlc_to_len(int dlc)
{
        static int len_table[16] = {1,  2,  3,  4,  5,  6,  7, 8,
                                    12, 16, 20, 24, 32, 48, 64};
        assert(dlc <= 15);
        return len_table[dlc];
}

static inline int len_to_dlc(int len)
{
        if (len <= 8)
                return len;
        if (len <= 12)
                return 9;
        if (len <= 16)
                return 10;
        if (len <= 20)
                return 11;
        if (len <= 24)
                return 12;
        if (len <= 32)
                return 13;
        if (len <= 48)
                return 14;
        return 15;
}

static bool IRAM_ATTR can_callback(twai_node_handle_t twai_node,
                                   const twai_rx_done_event_data_t *, void *arg)
{
        struct program *self = arg;
        struct can_frame frame;
        twai_frame_t twai_frame;
        uint32_t port;

        twai_frame.buffer     = frame.msg;
        twai_frame.buffer_len = 64;

        if (!twai_node_receive_from_isr(twai_node, &twai_frame)) {
                frame.id  = twai_frame.header.id;
                frame.len = dlc_to_len(twai_frame.header.dlc);

                /* If we receive a frame on our CANguard addresses, place it on
                   the matching queue. This is so the CANguard interface can
                   wait for a frame from any port. */

                if (frame.id >= self->canguard_iface.node.addr
                    && frame.id <= self->canguard_iface.node.addr + 15)
                {
                        port = frame.id - self->canguard_iface.node.addr;
                        xQueueSendFromISR(self->canguard_recv_queue[port],
                                          &frame, 0);
                        return false;
                }

                /* Otherwise, just push it to the standard CAN queue. */

                xQueueSendFromISR(self->can_recv_queue, &frame, 0);
        }

        return false;
}

int setup_can_bus(struct program *self)
{
        twai_onchip_node_config_t config;
        twai_event_callbacks_t callbacks;
        int err;

        self->can_recv_queue_depth      = 32;
        self->canguard_recv_queue_depth = 16;

        self->can_recv_queue =
            xQueueCreate(self->can_recv_queue_depth, sizeof(struct can_frame));
        xQueueAddToSet(self->can_recv_queue, self->all_event_queues);
        for (int i = 0; i < 16; i++) {
                self->canguard_recv_queue[i] = xQueueCreate(
                    self->canguard_recv_queue_depth, sizeof(struct can_frame));
                xQueueAddToSet(self->canguard_recv_queue[i],
                               self->all_event_queues);
        }

        setup_canguard(&self->canguard_iface, self, CONFIG_CANGUARD_NODE_ID);

        memset(&config, 0, sizeof(config));
        config.io_cfg.tx                = PIN_CAN_TX;
        config.io_cfg.rx                = PIN_CAN_RX;
        config.io_cfg.quanta_clk_out    = -1;
        config.io_cfg.bus_off_indicator = -1;
        config.data_timing.bitrate      = CAN_SPEED * 8;
        config.bit_timing.bitrate       = CAN_SPEED;
        config.tx_queue_depth           = 16;

        memset(&callbacks, 0, sizeof(callbacks));
        callbacks.on_rx_done = can_callback;

        err = twai_new_node_onchip(&config, &self->can_iface);
        if (err) {
                printf("error: failed to create TWAI node\n");
                return err;
        }

        ESP_ERROR_CHECK(twai_node_register_event_callbacks(self->can_iface,
                                                           &callbacks, self));
        ESP_ERROR_CHECK(twai_node_enable(self->can_iface));

        return 0;
}

int canfd_raw_send(struct program *self, struct can_frame *frame,
                   int timeout_ms)
{
        twai_frame_t msg;
        int err;

        msg.header.id         = frame->id;
        msg.header.brs        = 1;
        msg.header.ide        = 1;
        msg.header.fdf        = 1;
        msg.header.dlc        = len_to_dlc(frame->len);
        msg.buffer            = frame->msg;
        msg.buffer_len        = dlc_to_len(len_to_dlc(frame->len));
        msg.tx_queue_priority = 0;

        err = twai_node_transmit(self->can_iface, &msg, timeout_ms);
        if (err)
                return err;

        return twai_node_transmit_wait_all_done(self->can_iface, timeout_ms);
}

int canfd_raw_recv(struct program *self, struct can_frame *frame,
                   int timeout_ms)
{
        while (1) {
                if (xQueueReceive(self->can_recv_queue, frame,
                                  timeout_ms == -1 ? portMAX_DELAY
                                                   : pdMS_TO_TICKS(timeout_ms)))
                {
                        return 0;
                }

                /* If timeout_ms is not -1, it means we reached the timeout. */
                if (timeout_ms != -1)
                        return ESP_ERR_TIMEOUT;
        }
}
