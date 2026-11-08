/* Setup socket interface for CAN traffic.
   Copyright (c) 2026 bellrise */

#include "vnode.h"

#include <linux/can.h>
#include <linux/can/raw.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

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
        addr.can_family = AF_CAN;
        addr.can_ifindex = ifr.ifr_ifindex;

        sockopts = 1;
        err = setsockopt(sock, SOL_CAN_RAW, CAN_RAW_FD_FRAMES, &sockopts,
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

        self->can_sock = sock;
        self->name = settings->name;
        self->mode = settings->mode;
        self->node_id = settings->node_id;
        self->response_timeout = 100;
        self->verbose = settings->verbose;

        return 0;
}

int close_node(struct node *self)
{
        close(self->can_sock);
        return 0;
}
