/* Seeed 114992978 UART framing, receive queue and CAN configuration. */

#include "can.h"
#include "cli.h"
#include <hardware/irq.h>
#include <hardware/uart.h>
#include <pico/stdlib.h>
#include <pico/util/queue.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define PIN_UART_TX        0
#define PIN_UART_RX        1
#define UART_SPEED         9600
#define CAN_SPEED          250000
#define CAN_DATA_SPEED     CAN_SPEED
#define UART_RX_QUEUE_SIZE 4096
#define PACKET_TIMEOUT_US  100000
#define PACKET_START       0xaa
#define PACKET_CAN         1
#define PACKET_BITRATE     2
#define CAN_PAYLOAD_SIZE   64
#define PACKET_HEADER_SIZE 9
#define PACKET_OVERHEAD    4

static queue_t uart_rx_queue;
static uint32_t tx_frames;
static uint32_t rx_frames;
static uint32_t crc_errors;
static volatile uint32_t uart_rx_dropped;

/* Drain RX while the foreground is busy with crypto or USB output. */
static void uart_rx_irq(void)
{
        uint8_t ch;

        while (uart_is_readable(uart0)) {
                ch = uart_getc(uart0);

                if (!queue_try_add(&uart_rx_queue, &ch))
                        uart_rx_dropped++;
        }
}

static void print_bytes(const char *label, const uint8_t *data, size_t len)
{
        cli_printf("%s", label);
        for (size_t i = 0; i < len; i++)
                cli_printf(" %02x", data[i]);
        cli_printf("\n");
}

static uint16_t packet_crc(const uint8_t *data, size_t len)
{
        uint16_t crc = 0xffff;

        for (size_t i = 0; i < len; i++) {
                crc ^= data[i];
                for (int bit = 0; bit < 8; bit++)
                        crc = (crc >> 1) ^ ((crc & 1) ? 0xa001 : 0);
        }
        return crc;
}

/* Validate the UART envelope before passing a complete CAN frame upward. */
static void receive_packet(const uint8_t *data, size_t len,
                           void (*on_frame)(uint32_t, const uint8_t *, size_t,
                                            uint64_t))
{
        uint32_t id;
        uint16_t crc;

        crc = data[len - 2] | ((uint16_t) data[len - 1] << 8);
        if (packet_crc(data + 2, len - 4) != crc) {
                crc_errors++;
                print_bytes("UART RX bad CRC:", data, len);
                return;
        }
        if (len < 13 || data[2] != PACKET_CAN) {
                print_bytes("UART RX packet:", data, len);
                return;
        }
        if (data[10] > CAN_PAYLOAD_SIZE || len != (size_t) data[10] + 13) {
                print_bytes("UART RX invalid CAN length:", data, len);
                return;
        }
        rx_frames++;
        id = (uint32_t) data[3] | ((uint32_t) data[4] << 8)
           | ((uint32_t) data[5] << 16) | ((uint32_t) data[6] << 24);
        cli_printf("CAN RX id=0x%08lx EXT=%u RTR=%u FDF=%u len=%u CRC=OK\n",
                   (unsigned long) id, data[7], data[8], data[9], data[10]);
        print_bytes("  data:", data + 11, data[10]);
        if (data[7] == 1 && data[8] == 0 && data[9] == 1)
                on_frame(id, data + 11, data[10], time_us_64());
}

/* Keep binary packets intact; module diagnostics are separate text lines. */
void can_poll(void (*on_frame)(uint32_t, const uint8_t *, size_t, uint64_t))
{
        static uint8_t data[128];
        static size_t len;
        static uint64_t last_byte;
        static uint32_t last_dropped;
        uint8_t ch;
        uint32_t dropped;

        dropped = uart_rx_dropped;
        if (dropped != last_dropped) {
                cli_printf("UART RX buffer overflow: %lu bytes dropped total\n",
                           (unsigned long) dropped);
                last_dropped = dropped;
                len          = 0;
        }

        if (len && queue_is_empty(&uart_rx_queue)
            && time_us_64() - last_byte > PACKET_TIMEOUT_US)
        {
                if (data[0] == PACKET_START)
                        print_bytes("UART RX incomplete packet:", data, len);
                else
                        cli_printf("UART RX text: %.*s\n", (int) len, data);
                len = 0;
        }

        while (queue_try_remove(&uart_rx_queue, &ch)) {
                last_byte = time_us_64();
                if (len && data[0] == PACKET_START) {
                        data[len++] = ch;
                        if (len == 2
                            && (ch < 1
                                || ch > PACKET_HEADER_SIZE + CAN_PAYLOAD_SIZE))
                        {
                                print_bytes("UART RX invalid length:", data,
                                            len);
                                len = 0;
                        } else if (len >= 2 && len == (size_t) data[1] + 4) {
                                receive_packet(data, len, on_frame);
                                len = 0;
                        }
                        continue;
                }
                if (ch == '\r' || ch == '\n' || ch == PACKET_START) {
                        if (len)
                                cli_printf("UART RX text: %.*s\n", (int) len,
                                           data);
                        len = 0;
                        if (ch == PACKET_START)
                                data[len++] = ch;
                } else {
                        data[len++] = ch;
                        if (len == sizeof(data)) {
                                cli_printf("UART RX text: %.*s\n", (int) len,
                                           data);
                                len = 0;
                        }
                }
        }
}

static void put_le32(uint8_t *out, uint32_t value)
{
        for (int i = 0; i < 4; i++)
                out[i] = value >> (i * 8);
}

/* Length covers the command and its data; CRC excludes start and length. */
static void send_packet(uint8_t *packet)
{
        uint16_t crc;
        size_t len;

        len = packet[1];
        crc = packet_crc(packet + 2, len);

        packet[len + 2] = crc;
        packet[len + 3] = crc >> 8;
        uart_write_blocking(uart0, packet, len + 4);
        uart_tx_wait_blocking(uart0);
}

void can_configure(void)
{
        uint8_t packet[13] = {PACKET_START, PACKET_HEADER_SIZE, PACKET_BITRATE};

        /* Keep both phases at 250 kbit/s. The module sets BRS itself. */
        put_le32(packet + 3, CAN_SPEED);
        put_le32(packet + 7, CAN_DATA_SPEED);
        send_packet(packet);
}

void can_send(uint32_t id, const uint8_t *data, size_t len)
{
        uint8_t packet[PACKET_HEADER_SIZE + CAN_PAYLOAD_SIZE
                       + PACKET_OVERHEAD] = {PACKET_START, 0, PACKET_CAN};

        if (len > CAN_PAYLOAD_SIZE || id > 0x1fffffff)
                return;
        packet[1] = PACKET_HEADER_SIZE + len;
        put_le32(packet + 3, id);
        packet[7]  = 1; /* Extended identifier; RTR remains zero. */
        packet[9]  = 1; /* CAN-FD; the bridge exposes no separate BRS flag. */
        packet[10] = len;
        memcpy(packet + 11, data, len);
        send_packet(packet);
        tx_frames++;
}

void can_init(void)
{
        queue_init(&uart_rx_queue, sizeof(uint8_t), UART_RX_QUEUE_SIZE);
        uart_init(uart0, UART_SPEED);
        gpio_set_function(PIN_UART_TX, GPIO_FUNC_UART);
        gpio_set_function(PIN_UART_RX, GPIO_FUNC_UART);
        uart_set_format(uart0, 8, 1, UART_PARITY_NONE);
        uart_set_hw_flow(uart0, false, false);
        irq_set_exclusive_handler(UART0_IRQ, uart_rx_irq);
        irq_set_enabled(UART0_IRQ, true);
        uart_set_irqs_enabled(uart0, true, false);
}

void can_get_status(struct can_status *status)
{
        status->nominal_rate = CAN_SPEED;

        status->data_rate  = CAN_DATA_SPEED;
        status->uart_rate  = UART_SPEED;
        status->tx_frames  = tx_frames;
        status->rx_frames  = rx_frames;
        status->rx_dropped = uart_rx_dropped;
        status->crc_errors = crc_errors;
}
