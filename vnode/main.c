/* Test software for CANguard. Single process acts as a virtual node.
   Copyright (c) 2026 bellrise */

#include "vnode.h"
#include <c25519.h>
#include <canguard.h>
#include <getopt.h>
#include <linux/can.h>
#include <linux/can/raw.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <unistd.h>

static void usage()
{
        printf("usage: vnode [-h] [-i IFACE] [-b ADDR] [-c ADDR]\n\n"
               "\033[1mVirtual CAN node with CANguard support.\033[m\n\n"
               "Options:\n"
               "  -b, --bind ADDR           base address of node\n"
               "  -c, --connect ADDR        initiate connection to this "
               "adddress of a peer\n"
               "  -h, --help                show this page and exit\n"
               "  -i, --interface IFACE     SocketCAN-compatible interface, "
               "like vcan0\n"
               "  -l, --listen              listen for incoming handshakes\n"
               "  -n, --name NAME           up to 16-character string for the "
               "node name or serial number\n"
               "  -V, --verbose             enable more messages (leaks "
               "session secrets)\n"
               "\n");
}

static void check_node_id(long id)
{
        if (id < 0x800 || id > 0x1ffffff0) {
                printf("error: node ID must be within [800h, 1FFFFFF0h], found "
                       "0x%lx\n",
                       id);
                exit(1);
        }

        if ((id & 0x1ffffff0) != id) {
                printf("error: node ID must be 16-byte aligned (last nibble "
                       "0), found 0x%lx\n",
                       id);
                exit(1);
        }
}

static void parse_args(int argc, char **argv, struct settings *settings)
{
        long base_id;
        int opt;

        struct option long_options[] = {
            {     "bind", required_argument,    0, 'b'},
            {  "connect", required_argument,    0, 'c'},
            {     "help",       no_argument,    0, 'h'},
            {"interface", required_argument,    0, 'i'},
            {   "listen",       no_argument,    0, 'l'},
            {     "name", required_argument,    0, 'n'},
            { "testfile", required_argument,    0, 't'},
            {  "verbose",       no_argument,    0, 'V'},
            {       NULL,                 0, NULL,   0},
        };

        memset(settings, 0, sizeof(struct settings));

        while (1) {
                opt = getopt_long(argc, argv, "b:c:hi:ln:t:V", long_options,
                                  NULL);
                if (opt == -1)
                        break;

                switch (opt) {
                case 'b':
                        base_id = strtol(optarg, NULL, 0);
                        check_node_id(base_id);
                        settings->node_id = base_id;
                        break;

                case 'c':
                        if (settings->mode != VNODE_NONE) {
                                printf("error: cannot use %s, already selected "
                                       "operation mode\n",
                                       argv[optind - 2]);
                                exit(1);
                        }
                        base_id = strtol(optarg, NULL, 0);
                        check_node_id(base_id);
                        settings->peer_id = base_id;
                        settings->mode    = VNODE_CALL;
                        break;

                case 'h':
                        usage();
                        exit(0);
                        break;

                case 'i':
                        if (settings->iface)
                                free((void *) settings->iface);
                        settings->iface = strdup(optarg);
                        break;

                case 'l':
                        if (settings->mode != VNODE_NONE) {
                                printf("error: cannot use %s, already selected "
                                       "operation mode\n",
                                       argv[optind - 1]);
                                exit(1);
                        }
                        settings->mode = VNODE_LISTEN;
                        break;

                case 'n':
                        if (strlen(optarg) > 16) {
                                printf("error: name cannot be longer than 16 "
                                       "bytes\n");
                                exit(1);
                        }

                        if (settings->name)
                                free((void *) settings->name);
                        settings->name = strdup(optarg);
                        break;

                case 't':
                        if (settings->testfile)
                                free((void *) settings->testfile);
                        settings->testfile = strdup(optarg);
                        break;

                case 'V':
                        settings->verbose = true;
                        break;
                }
        }

        if (settings->iface == NULL) {
                printf("error: missing iface name\n");
                exit(1);
        }

        if (settings->node_id == 0) {
                printf("error: missing node ID\n");
                exit(1);
        }

        if (settings->mode == VNODE_NONE) {
                printf("error: no operation mode was selected, choose "
                       "--connect or --listen\n");
                exit(1);
        }
}

int main(int argc, char **argv)
{
        struct settings settings;
        struct session con;
        struct node self;

        parse_args(argc, argv, &settings);

        setup_node(&self, &settings);

        /* For testing purposes, prepare a brand new key for each process. */
        getrandom(self.key, 32, GRND_RANDOM);
        c25519_prepare(self.key);
        c25519_smult(self.pub, c25519_base_x, self.key);
        memset(self.sig, 0, 64);

        if (settings.verbose) {
                printf("# iface=%s\n", settings.iface);
                printf("# node_id=%08x\n", settings.node_id);
                printf("# peer_id=%08x\n", settings.peer_id);
                fflush(stdout);
        }

        if (settings.mode == VNODE_CALL)
                keyshare_call(&self, &con, settings.peer_id);
        if (settings.mode == VNODE_LISTEN)
                keyshare_listen(&self, &con);

        conv_simulate(&self, &con);

        close_node(&self);
}
