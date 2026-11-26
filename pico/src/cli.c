/* Small USB console with line editing and prompt-safe background output. */
#include "cli.h"
#include "can.h"
#include "canguard.h"
#include <ctype.h>
#include <errno.h>
#include <pico/stdlib.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char line[128];
static size_t len;
static bool prompt_visible;
static bool skip_lf;
static bool overflow;

void cli_printf(const char *format, ...)
{
        va_list args;

        if (prompt_visible) {
                printf("\r\033[2K");
                prompt_visible = false;
        }

        va_start(args, format);
        vprintf(format, args);
        va_end(args);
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

static void print_status(void)
{
        struct can_status can;
        struct canguard_status session;
        char speed[32];
        char local[20];
        char remote[20];
        char duration[24] = "--";
        char statistics[48];
        uint64_t seconds;
        unsigned active = 0;

        can_get_status(&can);
        snprintf(speed, sizeof(speed), "%luk/%luk",
                 (unsigned long) (can.nominal_rate / 1000),
                 (unsigned long) (can.data_rate / 1000));
        printf("\nNode ID     Speed        UART    Statistics\n"
               "----------  -----------  ------  --------------------\n"
               "0x%08lx  %-11s  %-6lu  %lu RX / %lu TX\n",
               (unsigned long) CANGUARD_NODE_ADDR, speed,
               (unsigned long) can.uart_rate, (unsigned long) can.rx_frames,
               (unsigned long) can.tx_frames);
        printf("\nLocal          Remote         Connected  Statistics       "
               "State\n"
               "-------------  -------------  ---------  ---------------  "
               "------------\n");

        for (unsigned port = 1; port <= CANGUARD_PORTS; port++) {
                canguard_get_status(port, &session);

                if (!session.local_addr)
                        continue;

                active++;
                strcpy(duration, "--");
                snprintf(local, sizeof(local), "0x%08lx:%lu",
                         (unsigned long) (session.local_addr & ~15u),
                         (unsigned long) (session.local_addr & 15));

                if (session.peer_addr) {
                        snprintf(remote, sizeof(remote), "0x%08lx:%lu",
                                 (unsigned long) (session.peer_addr & ~15u),
                                 (unsigned long) (session.peer_addr & 15));

                        if (session.connected_since) {
                                seconds =
                                    (time_us_64() - session.connected_since)
                                    / 1000000;
                                snprintf(duration, sizeof(duration),
                                         "%02llu:%02llu",
                                         (unsigned long long) (seconds / 60),
                                         (unsigned long long) (seconds % 60));
                        }
                } else {
                        snprintf(remote, sizeof(remote), "0x%08lx:--",
                                 (unsigned long) session.peer_base);
                }

                snprintf(statistics, sizeof(statistics), "%lu RX / %lu TX",
                         (unsigned long) session.rx_frames,
                         (unsigned long) session.tx_frames);
                printf("%-13s  %-13s  %-9s  %-15s  %s\n", local, remote,
                       duration, statistics, session.state);
        }

        if (!active)
                printf("No active connections.\n");

        printf("\nLast attempt: %s\n", session.last_result);

        if (can.rx_dropped || can.crc_errors)
                printf("UART errors: %lu dropped bytes / %lu CRC errors\n",
                       (unsigned long) can.rx_dropped,
                       (unsigned long) can.crc_errors);

        /* The bridge reports receipt, but provides no transmit ACK. */
        printf("TX counts submissions; connected time starts at KEYSHARE.\n\n");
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

static void run_command(void)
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
                        print_status();
        } else if (!strcmp(command, "connect")) {
                if (parse_base(args, &base))
                        printf("Usage: connect <base-address in hex>, e.g. "
                               "connect 0x15000010\n");
                else
                        canguard_connect(base, time_us_64());
        } else if (!strcmp(command, "send")) {
                port = parse_port(&args);

                if (!port || !*args)
                        printf("Usage: send <local-port 1-15> <message...>\n");
                else
                        canguard_send(port, (const uint8_t *) args,
                                      strlen(args));
        } else if (!strcmp(command, "disconnect")
                   || !strcmp(command, "reconnect") || !strcmp(command, "r"))
        {
                port = parse_port(&args);

                if (!port || *args)
                        printf("Usage: %s <local-port 1-15>\n", command);
                else if (!strcmp(command, "disconnect"))
                        canguard_disconnect(port);
                else
                        canguard_reconnect(port, time_us_64());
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

void cli_init(void)
{
        printf("\nPico CANguard console. Type help or h.\n");
        printf("> ");
        fflush(stdout);
        prompt_visible = true;
}

void cli_poll(void)
{
        int ch;

        show_prompt();

        /* Bound input work so a busy USB host cannot starve CAN processing. */
        for (int i = 0; i < 64; i++) {
                ch = getchar_timeout_us(0);

                if (ch == PICO_ERROR_TIMEOUT)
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
                                run_command();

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
