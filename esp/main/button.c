/* Button action, sends a message to all connected nodes.
   Copyright (c) 2026 bellrise */

#include "shared.h"
#include <driver/gpio.h>
#include <esp_log.h>
#include <esp_timer.h>
#include <inttypes.h>
#include <string.h>

#define TAG        "button"
#define DEBOUCE_US 1'000'000

static IRAM_ATTR void button_isr_handler(void *arg)
{
        struct program *self = arg;
        int pressed          = 1;

        BaseType_t woken = pdFALSE;
        if (xQueueSendFromISR(self->button_event_queue, &pressed, &woken)
            == pdTRUE)
                xSemaphoreGiveFromISR(self->event_ready, &woken);
        if (woken)
                portYIELD_FROM_ISR();
}

int setup_action_button(struct program *self, int gpio_pin)
{
        gpio_config_t config;
        int err;

        self->last_button_press  = esp_timer_get_time();
        self->button_event_queue = xQueueCreate(16, sizeof(int));
        if (!self->button_event_queue)
                return ESP_ERR_NO_MEM;

        memset(&config, 0, sizeof(config));

        config.pin_bit_mask = 1ULL << gpio_pin;
        config.intr_type    = GPIO_INTR_NEGEDGE;
        config.pull_down_en = GPIO_PULLDOWN_DISABLE;
        config.pull_up_en   = GPIO_PULLUP_ENABLE;
        config.mode         = GPIO_MODE_INPUT;

        err = gpio_config(&config);
        if (err)
                return err;
        err = gpio_install_isr_service(0);
        if (err)
                return err;
        return gpio_isr_handler_add(gpio_pin, button_isr_handler, self);
}

void handle_action_button_press(struct program *self)
{
        struct can_frame msg;
        int err;

        if (esp_timer_get_time() - DEBOUCE_US < self->last_button_press) {
                printf("debounced\n");
                return;
        }

        self->last_button_press = esp_timer_get_time();

        /* Send button press time to peer. */

        memcpy(msg.msg, &self->last_button_press,
               sizeof(self->last_button_press));
        msg.len = sizeof(int64_t);
        msg.id  = CONFIG_CANGUARD_PEER_ID;
        err     = canguard_send(&self->canguard_iface, &msg);

        if (err) {
                printf("error: failed to transmit message; err=%d\n", err);
                return;
        }

        ESP_LOGI(TAG, "Button pressed, sent press time %" PRIu64,
                 self->last_button_press);
}
