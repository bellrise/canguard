/* Setup socket interface for CAN traffic.
   Copyright (c) 2026 bellrise */

#include "vnode.h"
#include <ctype.h>
#include <errno.h>
#include <linux/can.h>
#include <linux/can/raw.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

static void rstrip(char *p)
{
        char *q;

        q = p + strlen(p) - 1;
        while (q >= p && isspace(*q)) {
                *q = 0;
                q--;
        }
}

static void add_message(struct node *self, const char *buf, int len, int source)
{
        struct message *msg;

        msg = malloc(sizeof(struct message));
        memcpy(msg->msg, buf, len);
        msg->len       = len;
        msg->source    = source;
        self->messages = realloc(self->messages, sizeof(struct message *)
                                                     * (self->n_messages + 1));
        self->messages[self->n_messages++] = msg;
}

static int parse_hex_byte(char *p)
{
        char buf[3];

        if (!isxdigit(p[0]) || !isxdigit(p[1])) {
                printf("error: testfile contains invalid hex value '%c%c'\n",
                       p[0], p[1]);
                exit(1);
        }

        buf[0] = p[0];
        buf[1] = p[1];
        buf[2] = 0;

        return strtol(buf, NULL, 16);
}

static void parse_testfile(struct node *self, const char *path)
{
        ssize_t msg_len;
        char buf[128];
        char msg[60];
        int line_size;
        int line;
        FILE *f;

        f = fopen(path, "r");
        if (f == NULL) {
                printf("error: failed to open test file '%s'\n", path);
                exit(1);
        }

        /* The test file format is as follows: empty lines or lines starting
           with '#' are ignored. Data lines contain the source character 'A'
           for caller and 'B' for client, like in the CANguard spec. Each data
           line is of the following format: "D:LL:HH...", where D is the source,
           LL is the hexadecimal length from "01" (1) to "3C" (60) and HH... are
           the hexadecimal-representation bytes of the message. A line this way
           cannot be longer than 125 characters + newline. */

        line = 0;

        while (1) {
                memset(buf, 0, sizeof(buf));
                if (!fgets(buf, 127, f))
                        break;

                line++;

                if (buf[125] != 0 && buf[125] != '\n') {
                        fclose(f);
                        printf("125='%c' (0x%x) buf='%s'\n", buf[125], buf[125],
                               buf);
                        printf("error: testfile line %d too long\n", line);
                        exit(1);
                }

                rstrip(buf);
                line_size = strlen(buf);

                if (line_size < 7)
                        continue;
                if (buf[0] != 'A' && buf[0] != 'B')
                        continue;
                if (buf[1] != ':' || buf[4] != ':')
                        continue;

                buf[4]  = 0;
                msg_len = strtol(&buf[2], NULL, 16);
                if (line_size != 5 + msg_len * 2) {
                        fclose(f);
                        printf("error: testfile size is different than data on "
                               "line %d\n",
                               line);
                        exit(1);
                }

                for (int i = 0; i < msg_len; i++)
                        msg[i] = parse_hex_byte(&buf[5 + i * 2]);

                add_message(self, msg, msg_len, buf[0]);
        }

        fclose(f);
}

int setup_node(struct node *self, struct settings *settings)
{
        struct sockaddr_can addr;
        struct ifreq ifr;
        int sockopts;
        int sock;
        int err;

        sock = socket(AF_CAN, SOCK_RAW, CAN_RAW);
        if (sock == -1) {
                printf("error: failed to open CAN socket\n");
                exit(1);
        }

        strncpy(ifr.ifr_name, settings->iface, IFNAMSIZ);
        err = ioctl(sock, SIOCGIFINDEX, &ifr);
        if (err == -1) {
                printf("error: cannot get interface name, does %s exist?\n",
                       settings->iface);
                exit(1);
        }

        memset(&addr, 0, sizeof(addr));
        addr.can_family  = AF_CAN;
        addr.can_ifindex = ifr.ifr_ifindex;

        sockopts = 1;
        err      = setsockopt(sock, SOL_CAN_RAW, CAN_RAW_FD_FRAMES, &sockopts,
                              sizeof(sockopts));
        if (err == -1) {
                printf("error: failed to enable CAN-FD on interface %s\n",
                       settings->iface);
                exit(1);
        }

        err = bind(sock, (struct sockaddr *) &addr, sizeof(addr));
        if (err == -1) {
                printf("error: failed to bind to %s interface\n",
                       settings->iface);
                exit(1);
        }

        self->can_sock         = sock;
        self->name             = settings->name;
        self->mode             = settings->mode;
        self->node_id          = settings->node_id;
        self->response_timeout = 100;
        self->verbose          = settings->verbose;
        self->messages         = NULL;
        self->n_messages       = 0;

        if (settings->testfile) {
                parse_testfile(self, settings->testfile);
                if (self->verbose)
                        printf("# n_messages=%d\n", self->n_messages);
        }

        return 0;
}

int close_node(struct node *self)
{
        close(self->can_sock);
        return 0;
}
