/* USB console and platform hooks for CANguard. */

#include "can.h"
#include "canguard.h"
#include "cli.h"
#include <pico/rand.h>
#include <pico/stdlib.h>

void canguard_random_bytes(uint8_t *data, size_t len)
{
        uint32_t value;

        for (size_t i = 0; i < len; i++) {
                if (!(i % 4))
                        value = get_rand_32();
                data[i] = value >> (8 * (i % 4));
        }
}

/* CANguard only depends on these hooks; the UART bridge stays separate. */
void canguard_send_frame(uint32_t id, const uint8_t *data, size_t len)
{
        can_send(id, data, len);
}

int main(void)
{
        stdio_init_all();
        can_init();
        /* Allow the module to boot before configuring its CAN controller. */
        sleep_ms(2000);
        can_configure();
        canguard_init();
        /* Process configuration replies before opening the console. */
        sleep_ms(100);
        can_poll(canguard_receive);
        cli_init();

        while (1) {
                can_poll(canguard_receive);
                canguard_poll(time_us_64());
                cli_poll();
                sleep_ms(1);
        }
}
