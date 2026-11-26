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
#define BRS_SPEED  250'000

static bool IRAM_ATTR can_callback(twai_node_handle_t twai_node,
                                   const twai_rx_done_event_data_t *, void *arg)
{
        struct program *self    = arg;
        struct can_frame frame  = {0};
        twai_frame_t twai_frame = {0};
        BaseType_t woken        = pdFALSE;
        uint32_t port;

        twai_frame.buffer     = frame.msg;
        twai_frame.buffer_len = 64;

        if (!twai_node_receive_from_isr(twai_node, &twai_frame)) {
                if (twai_frame.header.rtr)
                        return false;
                frame.id  = twai_frame.header.id;
                frame.len = twaifd_dlc2len(twai_frame.header.dlc);
                if (!twai_frame.header.fdf && frame.len > 8)
                        frame.len = 8;

                /* If we receive a frame on our CANguard addresses, place it on
                   the matching queue. This is so the CANguard interface can
                   wait for a frame from any port. */

                if (frame.id >= self->canguard_iface.node.addr
                    && frame.id <= self->canguard_iface.node.addr + 15)
                {
                        port = frame.id - self->canguard_iface.node.addr;
                        if (xQueueSendFromISR(self->canguard_recv_queue[port],
                                              &frame, &woken)
                            == pdTRUE)
                                xSemaphoreGiveFromISR(self->event_ready,
                                                      &woken);
                        return woken == pdTRUE;
                }

                /* Otherwise, just push it to the standard CAN queue. */

                if (xQueueSendFromISR(self->can_recv_queue, &frame, &woken)
                    == pdTRUE)
                        xSemaphoreGiveFromISR(self->event_ready, &woken);
        }

        return woken == pdTRUE;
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
        if (!self->can_recv_queue)
                return ESP_ERR_NO_MEM;
        for (int i = 0; i < 16; i++) {
                self->canguard_recv_queue[i] = xQueueCreate(
                    self->canguard_recv_queue_depth, sizeof(struct can_frame));
                if (!self->canguard_recv_queue[i])
                        return ESP_ERR_NO_MEM;
        }

        err = setup_canguard(&self->canguard_iface, self,
                             CONFIG_CANGUARD_NODE_ID);
        if (err)
                return err;

        memset(&config, 0, sizeof(config));
        config.io_cfg.tx                = PIN_CAN_TX;
        config.io_cfg.rx                = PIN_CAN_RX;
        config.io_cfg.quanta_clk_out    = -1;
        config.io_cfg.bus_off_indicator = -1;
        config.data_timing.bitrate      = BRS_SPEED;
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

int canfd_raw_send(struct program *self, struct can_frame *frame)
{
        twai_frame_t msg = {0};
        uint8_t data[64] = {0};
        int err;

        if (!frame || frame->len > 64 || frame->id > 0x1fffffff)
                return ESP_ERR_INVALID_ARG;

        memcpy(data, frame->msg, frame->len);
        msg.header.id  = frame->id;
        msg.header.brs = 0;
        msg.header.ide = 1;
        msg.header.fdf = 1;
        msg.header.dlc = twaifd_len2dlc(frame->len);
        msg.buffer     = data;
        msg.buffer_len = twaifd_dlc2len(msg.header.dlc);

        err = twai_node_transmit(self->can_iface, &msg, -1);
        if (!err) {
                /* Even an infinite wait can fail on bus-off. Do not return
                   with the driver still holding pointers into this stack. */
                ESP_ERROR_CHECK(
                    twai_node_transmit_wait_all_done(self->can_iface, -1));
        }
        return err;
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
