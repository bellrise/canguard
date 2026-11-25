/* CAN bus testing software
   Copyright (c) 2026 bellrise */

#include "shared.h"
#include <esp_chip_info.h>
#include <esp_log.h>
#include <esp_timer.h>
#include <esp_twai_onchip.h>
#include <esp_twai_types.h>
#include <stdio.h>
#include <string.h>

#ifndef NULL
# define NULL (void *) 0
#endif

#define PIN_BUTTON 25
#define TAG        "main"

static void print_chip_info()
{
        esp_chip_info_t info;

        esp_chip_info(&info);

        printf("Board info: %d core(s), revision %d.%d, model %d\n", info.cores,
               (info.revision & 0xF00) >> 16, info.revision & 0xFF, info.model);
        printf("Features: ");

        if (info.features & CHIP_FEATURE_EMB_FLASH)
                printf("emb-flash ");
        if (info.features & CHIP_FEATURE_EMB_PSRAM)
                printf("emb-psram ");
        if (info.features & CHIP_FEATURE_BLE)
                printf("ble ");

        printf("\n");
}

void app_main(void)
{
        QueueSetMemberHandle_t ready;
        struct program self;
        struct can_frame msg;

        print_chip_info();

        memset(&self, 0, sizeof(self));
        self.all_event_queues = xQueueCreateSet(256);

        setup_action_button(&self, PIN_BUTTON);
        setup_can_bus(&self);

        /* Initialize a connection to the peer, or wait. */

        if (CONFIG_CANGUARD_PEER_ID > CONFIG_CANGUARD_NODE_ID) {
                canguard_keyshare(&self.canguard_iface,
                                  CONFIG_CANGUARD_PEER_ID);
        }

        /* Wait in a loop for any event. */

        while (1) {
                ready =
                    xQueueSelectFromSet(self.all_event_queues, portMAX_DELAY);

                /* Send a CAN frame when the button is pressed. */
                if (ready == self.button_event_queue)
                        handle_action_button_press(&self);

                /* We read some unencrypted CAN frame on our interface. */
                if (ready == self.can_recv_queue
                    && xQueueReceive(self.can_recv_queue, &msg, 0))
                {
                        ESP_LOGD(TAG, "CAN frame from 0x%x of length %d with:",
                                 msg.id, msg.len);
                        ESP_LOG_BUFFER_HEX_LEVEL(TAG, msg.msg, msg.len,
                                                 ESP_LOG_DEBUG);
                }

                /* If we got port 0, this is a CANguard control message. */
                if (ready == self.canguard_recv_queue[0])
                        canguard_consume_control_message(&self);

                /* Collect messages from all the other ports. */
                while (canguard_recv_any(&self.canguard_iface, &msg)) {
                        ESP_LOGI(
                            TAG,
                            "CANguard message from 0x%x of length %d with:",
                            msg.id, msg.len);
                        ESP_LOG_BUFFER_HEX(TAG, msg.msg, msg.len);
                }
        }
}
