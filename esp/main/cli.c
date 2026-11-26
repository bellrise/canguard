/* USB Serial/JTAG console; all CANguard operations run in app_main. */
#include "shared.h"
#include <ctype.h>
#include <driver/usb_serial_jtag.h>
#include <driver/usb_serial_jtag_vfs.h>
#include <errno.h>
#include <esp_log.h>
#include <esp_timer.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char line[128];
static size_t len;
static atomic_bool prompt_visible;
static vprintf_like_t log_output = vprintf;
static bool skip_lf;
static bool overflow;

/* Preserve ordinary ESP logs, restoring partially typed input on the next poll.
 */
static int console_log(const char *format, va_list args)
{
        int result;

        flockfile(stdout);

        if (atomic_exchange(&prompt_visible, false))
                printf("\r\033[2K");

        result = log_output(format, args);
        funlockfile(stdout);
        return result;
}

static void print_help(void)
{
        printf("Commands:\n"
               "  help      h  Show this help\n"
               "  status    s  Show session and CAN transport status\n"
               "  connect <base-hex>  Connect to a CANguard node\n"
               "  reconnect <via> / r <via>  Reconnect a local port\n"
               "  disconnect <via>  Close a connection by local port\n"
               "  send <via> <message...>  Send 1-60 bytes via a local port\n");
}

static void print_status(struct program *self)
{
        struct canguard_interface *iface = &self->canguard_iface;
        unsigned active                  = 0;
        char local[20];
        char remote[20];
        char duration[24];
        char statistics[48];
        uint64_t seconds;

        for (unsigned i = 0; i < 15; i++)
                active += iface->slots[i] == SLOT_LINK;

        printf("\nNode ID     Speed        BRS  Connections\n"
               "----------  -----------  ---  -----------\n"
               "0x%08lx  %luk/%luk    on   %u / 15\n",
               (unsigned long) iface->node.addr,
               (unsigned long) CAN_SPEED / 1000,
               (unsigned long) BRS_SPEED / 1000, active);
        printf("\nLocal          Remote         Connected  Statistics       "
               "State\n"
               "-------------  -------------  ---------  ---------------  "
               "----------\n");

        for (unsigned i = 0; i < 15; i++) {
                const struct canguard_slot_info *info = &iface->info[i];
                uint32_t peer = iface->sessions[i].peer_addr;

                if (iface->slots[i] != SLOT_LINK)
                        continue;

                snprintf(local, sizeof(local), "0x%08lx:%u",
                         (unsigned long) iface->node.addr, i + 1);
                snprintf(remote, sizeof(remote), "0x%08lx:%lu",
                         (unsigned long) (peer & ~15u),
                         (unsigned long) (peer & 15));
                strcpy(duration, "--");

                if (info->connected_since) {
                        seconds = (esp_timer_get_time() - info->connected_since)
                                / 1000000;
                        snprintf(duration, sizeof(duration), "%02llu:%02llu",
                                 (unsigned long long) (seconds / 60),
                                 (unsigned long long) (seconds % 60));
                }

                snprintf(statistics, sizeof(statistics), "%lu RX / %lu TX",
                         (unsigned long) info->rx_frames,
                         (unsigned long) info->tx_frames);
                printf("%-13s  %-13s  %-9s  %-15s  %s\n", local, remote,
                       duration, statistics,
                       info->connected_since ? "Ready" : "Connecting");
        }

        if (!active)
                printf("No active connections.\n");
}

static void report_result(int err)
{
        if (err)
                printf("Command failed: %s\n", esp_err_to_name(err));
        else
                printf("Done.\n");
}

static void send_message(struct program *self, unsigned port, const char *text)
{
        struct can_frame frame = {0};
        size_t size            = strlen(text);

        if (!size || size > 60) {
                printf("Message must contain 1-60 bytes.\n");
                return;
        }

        if (self->canguard_iface.slots[port - 1] != SLOT_LINK
            || !self->canguard_iface.info[port - 1].connected_since)
        {
                printf("No ready connection on local port %u.\n", port);
                return;
        }

        frame.len = size;
        memcpy(frame.msg, text, size);
        report_result(
            canguard_send_on_port(&self->canguard_iface, port, &frame));
}

/* Consume one decimal local port, leaving the message (if any) untouched. */
static unsigned parse_port(char **args)
{
        char *p       = *args;
        unsigned port = 0;

        if (*p < '0' || *p > '9')
                return 0;

        while (*p >= '0' && *p <= '9') {
                port = port * 10 + (*p++ - '0');

                if (port > 15)
                        return 0;
        }

        if (*p && *p != ' ' && *p != '\t')
                return 0;

        while (*p == ' ' || *p == '\t')
                p++;

        *args = p;
        return port;
}

static int parse_base(char *args, uint32_t *base)
{
        char *end;
        unsigned long value;

        if (!isxdigit((unsigned char) *args))
                return -1;

        errno = 0;
        value = strtoul(args, &end, 16);

        if (errno || end == args || value < 0x100 || value > 0x1ffffff0
            || (value & 15))
                return -1;

        while (*end == ' ' || *end == '\t')
                end++;

        if (*end)
                return -1;

        *base = value;
        return 0;
}

static void run_command(struct program *self)
{
        char *command = line;
        char *args;
        unsigned port;
        uint32_t base;

        line[len] = 0;

        while (*command == ' ' || *command == '\t')
                command++;

        if (!*command)
                return;

        args = command;

        while (*args && *args != ' ' && *args != '\t')
                args++;

        if (*args)
                *args++ = 0;

        while (*args == ' ' || *args == '\t')
                args++;

        if (!strcmp(command, "help") || !strcmp(command, "h")) {
                if (*args)
                        printf("Usage: help\n");
                else
                        print_help();
        } else if (!strcmp(command, "status") || !strcmp(command, "s")) {
                if (*args)
                        printf("Usage: status\n");
                else
                        print_status(self);
        } else if (!strcmp(command, "connect")) {
                if (parse_base(args, &base))
                        printf("Usage: connect <base-address in hex>, e.g. "
                               "connect 0x15000010\n");
                else
                        report_result(
                            canguard_keyshare(&self->canguard_iface, base));
        } else if (!strcmp(command, "send")) {
                port = parse_port(&args);

                if (!port || !*args)
                        printf("Usage: send <local-port 1-15> <message...>\n");
                else
                        send_message(self, port, args);
        } else if (!strcmp(command, "disconnect")
                   || !strcmp(command, "reconnect") || !strcmp(command, "r"))
        {
                port = parse_port(&args);

                if (!port || *args)
                        printf("Usage: %s <local-port 1-15>\n", command);
                else if (!strcmp(command, "disconnect"))
                        report_result(
                            canguard_disconnect(&self->canguard_iface, port));
                else
                        report_result(
                            canguard_reconnect(&self->canguard_iface, port));
        } else {
                printf("Unknown command '%s'. Type help or h.\n", command);
        }
}

static void show_prompt(void)
{
        if (!prompt_visible) {
                line[len] = 0;
                printf("> %s", line);
                prompt_visible = true;
        }
}

int cli_init(void)
{
        usb_serial_jtag_driver_config_t config =
            USB_SERIAL_JTAG_DRIVER_CONFIG_DEFAULT();
        int err;

        /* Buffer keystrokes while a synchronous handshake waits for its peer.
         */
        config.rx_buffer_size = 512;

        if (!usb_serial_jtag_is_driver_installed()) {
                err = usb_serial_jtag_driver_install(&config);

                if (err)
                        return err;
        }

        /* The polling VFS backend flushes only on newline. Use the driver
           for prompt and character echo as well as buffered input. */
        usb_serial_jtag_vfs_use_driver();
        log_output = esp_log_set_vprintf(console_log);
        printf("\nESP CANguard console. Type help or h.\n");
        show_prompt();
        fflush(stdout);
        return ESP_OK;
}

void cli_poll(struct program *self)
{
        unsigned char ch;

        show_prompt();

        /* Bound input work so a busy USB host cannot starve CAN processing. */
        for (int i = 0; i < 64; i++) {
                if (usb_serial_jtag_read_bytes(&ch, 1, 0) != 1)
                        break;

                if (skip_lf && ch == '\n') {
                        skip_lf = false;
                        continue;
                }

                skip_lf = ch == '\r';

                if (ch == '\r' || ch == '\n') {
                        printf("\n");
                        prompt_visible = false;

                        if (overflow)
                                printf("Command too long; maximum 127 "
                                       "characters.\n");
                        else
                                run_command(self);

                        len      = 0;
                        overflow = false;
                } else if (ch == 3 || ch == 21) {
                        /* Ctrl-C cancels input; Ctrl-U clears the edited line.
                         */
                        printf("\r\033[2K%s", ch == 3 ? "^C\n" : "");
                        len            = 0;
                        overflow       = false;
                        prompt_visible = false;
                } else if (ch == '\b' || ch == 127) {
                        if (len && !overflow) {
                                len--;
                                printf("\b \b");
                        }
                } else if ((ch >= 32 && ch <= 126) || ch == '\t') {
                        if (len < sizeof(line) - 1 && !overflow) {
                                line[len++] = ch;
                                putchar(ch);
                        } else {
                                overflow = true;
                        }
                }

                show_prompt();
        }

        show_prompt();
        fflush(stdout);
}
